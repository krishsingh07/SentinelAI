from io import BytesIO
import json
from pathlib import PurePath

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pypdf import PdfReader
from pypdf.errors import PdfReadError
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import KnowledgeEntry, User
from app.schemas import AIKnowledgeCreate, AIKnowledgeRead, AIKnowledgeUpdate
from app.security import get_current_user, require_roles


router = APIRouter(prefix="/api/ai/knowledge", tags=["AI knowledge base"])

_maximum_upload_bytes = 2 * 1024 * 1024
_maximum_text_characters = 100_000
_supported_extensions = {".txt", ".md", ".csv", ".json", ".pdf"}


@router.get("", response_model=list[AIKnowledgeRead])
def list_knowledge(
    query: str | None = Query(default=None, max_length=120, alias="q"),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[KnowledgeEntry]:
    statement = select(KnowledgeEntry).order_by(KnowledgeEntry.topic, KnowledgeEntry.title).limit(200)
    if query and query.strip():
        term = f"%{query.strip()}%"
        statement = statement.where(
            or_(
                KnowledgeEntry.title.ilike(term),
                KnowledgeEntry.topic.ilike(term),
                KnowledgeEntry.content.ilike(term),
                KnowledgeEntry.source_name.ilike(term),
            )
        )
    return list(db.scalars(statement))


@router.post("", response_model=AIKnowledgeRead, status_code=status.HTTP_201_CREATED)
def create_knowledge(
    payload: AIKnowledgeCreate,
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> KnowledgeEntry:
    entry = KnowledgeEntry(**payload.model_dump(), created_by=user.id)
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


@router.put("/{entry_id}", response_model=AIKnowledgeRead)
def update_knowledge(
    entry_id: str,
    payload: AIKnowledgeUpdate,
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> KnowledgeEntry:
    entry = db.get(KnowledgeEntry, entry_id)
    if entry is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Knowledge entry not found.")
    if entry.is_builtin and user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only administrators can edit built-in references.")
    if user.role != "admin" and entry.created_by != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Knowledge entry not found.")

    for field, value in payload.model_dump(exclude_unset=True).items():
        if field in {"title", "topic", "content"} and isinstance(value, str):
            value = value.strip()
        setattr(entry, field, value)
    db.commit()
    db.refresh(entry)
    return entry


@router.delete("/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_knowledge(
    entry_id: str,
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> None:
    entry = db.get(KnowledgeEntry, entry_id)
    if entry is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Knowledge entry not found.")
    if entry.is_builtin and user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only administrators can remove built-in references.")
    if user.role != "admin" and entry.created_by != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Knowledge entry not found.")
    db.delete(entry)
    db.commit()


@router.post("/upload", response_model=AIKnowledgeRead, status_code=status.HTTP_201_CREATED)
async def upload_knowledge_document(
    file: UploadFile = File(...),
    topic: str = Form(default="Uploaded reference", max_length=100),
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> KnowledgeEntry:
    filename = PurePath((file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]).name
    extension = PurePath(filename).suffix.casefold()
    if not filename or extension not in _supported_extensions:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Upload a UTF-8 .txt, .md, .csv, .json, or non-encrypted .pdf reference file.",
        )

    try:
        contents = await file.read(_maximum_upload_bytes + 1)
    finally:
        await file.close()
    if len(contents) > _maximum_upload_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Reference files are limited to 2 MB.")

    if extension == ".pdf":
        if not contents.startswith(b"%PDF-"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The uploaded file is not a valid PDF.")
        try:
            reader = PdfReader(BytesIO(contents), strict=True)
            if reader.is_encrypted:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password-protected PDFs are not supported.")
            if len(reader.pages) > 100:
                raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="PDF references are limited to 100 pages.")
            extracted = "\n".join(page.extract_text() or "" for page in reader.pages)
        except PdfReadError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The PDF could not be read.") from exc
    else:
        try:
            extracted = contents.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Text references must use UTF-8 encoding.") from exc
        if extension == ".json":
            try:
                json.loads(extracted)
            except json.JSONDecodeError as exc:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The uploaded JSON reference is invalid.") from exc

    extracted = extracted.strip()
    if not extracted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No readable text was found in the document.")
    if len(extracted) > _maximum_text_characters:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Extracted reference text exceeds the 100,000 character limit.",
        )

    entry = KnowledgeEntry(
        title=filename[:200],
        topic=topic.strip()[:100] or "Uploaded reference",
        content=extracted,
        source_name="Uploaded reference document",
        uploaded_filename=filename[:255],
        created_by=user.id,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
