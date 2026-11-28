import React from 'react';
import { Modal } from './Modal';
import { AlertTriangle, ShieldAlert } from 'lucide-react';

interface ConfirmationDialogProps {
  isOpen: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  description: string;
  confirmText?: string;
  cancelText?: string;
  isDestructive?: boolean;
  isAuthorization?: boolean;
}

export const ConfirmationDialog: React.FC<ConfirmationDialogProps> = ({
  isOpen,
  onClose,
  onConfirm,
  title,
  description,
  confirmText = 'Confirm',
  cancelText = 'Cancel',
  isDestructive = false,
  isAuthorization = false
}) => {
  return (
    <Modal isOpen={isOpen} onClose={onClose} title={title} maxWidth="md">
      <div className="space-y-4">
        <div className="flex items-start gap-3 rounded-lg bg-slate-950/60 p-3.5 border border-slate-800">
          <div
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg ${
              isAuthorization
                ? 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                : isDestructive
                ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                : 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
            }`}
          >
            {isAuthorization ? <ShieldAlert className="h-5 w-5" /> : <AlertTriangle className="h-5 w-5" />}
          </div>
          <div className="text-xs text-slate-300 leading-relaxed pt-0.5">
            {description}
          </div>
        </div>

        {isAuthorization && (
          <div className="rounded-md border border-blue-500/30 bg-blue-500/5 p-3 text-[11px] text-blue-200">
            <span className="font-semibold block text-blue-400 mb-1">LEGAL & ETHICAL NOTICE</span>
            By proceeding, you certify that you have express written permission from the asset owner to assess this target. Unauthorized testing of web applications violates computer crime legislation.
          </div>
        )}

        <div className="flex justify-end gap-3 pt-3 border-t border-slate-800">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg px-4 py-2 text-xs font-medium text-slate-400 hover:bg-slate-800 hover:text-white transition-colors"
          >
            {cancelText}
          </button>
          <button
            type="button"
            onClick={() => {
              onConfirm();
              onClose();
            }}
            className={`rounded-lg px-4 py-2 text-xs font-semibold text-white transition-colors ${
              isDestructive
                ? 'bg-rose-600 hover:bg-rose-500'
                : isAuthorization
                ? 'bg-blue-600 hover:bg-blue-500 shadow-glow-sm'
                : 'bg-indigo-600 hover:bg-indigo-500'
            }`}
          >
            {confirmText}
          </button>
        </div>
      </div>
    </Modal>
  );
};
