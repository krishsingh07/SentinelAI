from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, EmailStr, Field, field_validator


def to_camel(value: str) -> str:
    first, *rest = value.split("_")
    return first + "".join(part.capitalize() for part in rest)


class APIModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class UserCreate(APIModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    organization: str = Field(default="Security Audit Team", max_length=160)


class AdminUserCreate(UserCreate):
    role: Literal["admin", "security_analyst", "viewer"] = "viewer"


class UserLogin(APIModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class UserRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    name: str
    email: str
    role: Literal["admin", "security_analyst", "viewer"]
    organization: str


class AuthResponse(APIModel):
    success: bool = True
    token: str
    user: UserRead


class UserEnvelope(APIModel):
    success: bool = True
    user: UserRead


class MessageResponse(APIModel):
    success: bool = True
    message: str


class TargetCreate(APIModel):
    name: str = Field(min_length=2, max_length=160)
    url: AnyHttpUrl
    environment: Literal["development", "staging", "production"] = "development"
    description: str = Field(default="", max_length=4000)
    scope_definition: str = Field(min_length=1, max_length=8000)
    tags: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("name", "scope_definition")
    @classmethod
    def trim_required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field must not be blank.")
        return value

    @field_validator("url")
    @classmethod
    def reject_url_credentials(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        if value.username or value.password:
            raise ValueError("Target URLs must not contain credentials.")
        if value.query or value.fragment:
            raise ValueError("Target URLs must not contain query parameters or fragments.")
        return value


class TargetUpdate(APIModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    url: AnyHttpUrl | None = None
    environment: Literal["development", "staging", "production"] | None = None
    description: str | None = Field(default=None, max_length=4000)
    scope_definition: str | None = Field(default=None, min_length=1, max_length=8000)
    tags: list[str] | None = Field(default=None, max_length=32)

    @field_validator("url")
    @classmethod
    def reject_updated_url_credentials(cls, value: AnyHttpUrl | None) -> AnyHttpUrl | None:
        if value is not None and (value.username or value.password):
            raise ValueError("Target URLs must not contain credentials.")
        if value is not None and (value.query or value.fragment):
            raise ValueError("Target URLs must not contain query parameters or fragments.")
        return value


class TargetAuthorization(APIModel):
    scope_definition: str = Field(min_length=1, max_length=8000)
    authorization_reference: str = Field(min_length=3, max_length=512)

    @field_validator("scope_definition", "authorization_reference")
    @classmethod
    def trim_required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field must not be blank.")
        return value


class TargetRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    owner_id: str
    name: str
    url: str
    environment: str
    description: str
    scope_definition: str
    authorization_status: str
    authorization_reference: str | None
    authorized_by: str | None
    authorization_date: datetime | None
    tags: list[str]
    created_at: datetime
    updated_at: datetime
    last_assessment_at: datetime | None
    risk_score: int
    is_demo: bool
    is_archived: bool = False
    archived_at: datetime | None = None
    previous_authorization_status: str | None = None


class ScanStart(APIModel):
    target_id: str


class FindingRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    target_id: str
    scan_id: str
    test_case_id: str | None
    name: str
    category: str
    severity: str
    description: str
    evidence: str
    remediation: str
    status: str
    detected_at: datetime
    is_demo: bool


class ScanRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    target_id: str
    initiated_by: str
    status: str
    started_at: datetime
    completed_at: datetime
    duration_ms: int
    final_url: str
    http_status: int | None
    checks: list[dict[str, object]]
    label: str
    is_demo: bool
    risk_prediction_status: str = "not_generated"
    risk_prediction: dict[str, object] | None = None
    advisory_risk_prediction: dict[str, Any] | None = None


class FindingUpdate(APIModel):
    status: Literal["open", "confirmed", "false_positive", "resolved"]


class TestCaseRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    name: str
    objective: str
    steps: list[str]
    expected_result: str
    active: bool


class TestExecute(APIModel):
    target_id: str | None = None


class TestResultRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    test_case_id: str
    target_id: str | None
    vulnerability_id: str | None
    executed_by: str | None
    status: Literal["pending", "passed", "failed", "error", "needs_review"]
    actual_result: str
    evidence: str
    executed_at: datetime
    is_demo: bool

    @field_validator("status", mode="before")
    @classmethod
    def normalize_legacy_test_status(cls, value: str) -> str:
        return {
            "reproduced": "failed",
            "not_reproduced": "passed",
        }.get(value, value)


class RiskFeatures(APIModel):
    https_enabled: bool | None = None
    csp_enabled: bool | None = None
    hsts_enabled: bool | None = None
    x_frame_options_enabled: bool | None = None
    x_content_type_options_enabled: bool | None = None
    secure_cookie_enabled: bool | None = None
    httponly_cookie_enabled: bool | None = None
    samesite_cookie_enabled: bool | None = None


class AIAnalyze(APIModel):
    vulnerability_id: str


class AIAnalysisRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    vulnerability_id: str
    provider: str
    response: dict[str, object]
    created_at: datetime


class AIChatRequest(APIModel):
    message: str = Field(min_length=1, max_length=4000)
    include_demo: bool = True
    conversation_id: str | None = Field(default=None, max_length=36)
    finding_id: str | None = Field(default=None, max_length=36)
    scan_id: str | None = Field(default=None, max_length=36)
    ml_prediction_id: str | None = Field(default=None, max_length=36)

    @field_validator("message")
    @classmethod
    def trim_message(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Message must not be blank.")
        return value


class AIMessageRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    role: Literal["user", "assistant"]
    content: str
    context: dict[str, object]
    created_at: datetime


class AIConversationRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    title: str
    context: dict[str, object]
    created_at: datetime
    updated_at: datetime


class AIChatResponse(APIModel):
    conversation: AIConversationRead
    message: AIMessageRead
    context_summary: list[str]
    knowledge_sources: list[str]


class AIKnowledgeCreate(APIModel):
    title: str = Field(min_length=2, max_length=200)
    topic: str = Field(min_length=2, max_length=100)
    content: str = Field(min_length=20, max_length=100000)
    source_name: str | None = Field(default=None, max_length=200)
    source_url: str | None = Field(default=None, max_length=2048)

    @field_validator("title", "topic", "content")
    @classmethod
    def trim_knowledge_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field must not be blank.")
        return value

    @field_validator("source_url")
    @classmethod
    def validate_knowledge_source_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        parsed = urlsplit(value.strip())
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Reference URLs must use HTTPS and must not contain credentials.")
        return value.strip()


class AIKnowledgeUpdate(APIModel):
    title: str | None = Field(default=None, min_length=2, max_length=200)
    topic: str | None = Field(default=None, min_length=2, max_length=100)
    content: str | None = Field(default=None, min_length=20, max_length=100000)
    source_name: str | None = Field(default=None, max_length=200)
    source_url: str | None = Field(default=None, max_length=2048)

    @field_validator("source_url")
    @classmethod
    def validate_updated_knowledge_source_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        parsed = urlsplit(value.strip())
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Reference URLs must use HTTPS and must not contain credentials.")
        return value.strip()


class AIKnowledgeRead(APIModel):
    model_config = ConfigDict(from_attributes=True, alias_generator=to_camel, populate_by_name=True)

    id: str
    title: str
    topic: str
    content: str
    source_name: str | None
    source_url: str | None
    uploaded_filename: str | None
    is_builtin: bool
    created_at: datetime
    updated_at: datetime


class AIConfigurationUpdate(APIModel):
    provider: str = Field(default="openai_compatible", min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    model: str = Field(min_length=1, max_length=160)
    base_url: str = Field(min_length=12, max_length=500)

    @field_validator("model")
    @classmethod
    def trim_model(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Model must not be blank.")
        return value

    @field_validator("provider")
    @classmethod
    def trim_provider(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Provider identifier must not be blank.")
        return value

    @field_validator("base_url")
    @classmethod
    def validate_provider_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Provider URL must be an HTTPS URL without credentials, query, or fragment.")
        return value


class AIConfigurationRead(APIModel):
    provider: str
    model: str
    base_url: str
    api_key_configured: bool


class AITestRequest(APIModel):
    message: str = Field(min_length=1, max_length=1000)

    @field_validator("message")
    @classmethod
    def trim_test_message(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Message must not be blank.")
        return value


class AITestResponse(APIModel):
    provider: str
    model: str
    answer: str
