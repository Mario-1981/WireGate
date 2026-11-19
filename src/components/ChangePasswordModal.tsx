import React, { useState } from 'react';
import { X } from 'lucide-react';
import { useI18n } from '../lib/i18n';

interface ChangePasswordModalProps {
  isOpen: boolean;
  minLength: number;
  onClose: () => void;
  onChangePassword: (currentPassword: string, newPassword: string) => Promise<void>;
}

export const ChangePasswordModal: React.FC<ChangePasswordModalProps> = ({
  isOpen,
  minLength,
  onClose,
  onChangePassword,
}) => {
  const { t } = useI18n();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (newPassword.length < minLength) {
      setError(t('password.errMinLength', { min: minLength }));
      return;
    }
    if (newPassword !== confirmPassword) {
      setError(t('password.errMismatch'));
      return;
    }

    setSaving(true);
    try {
      await onChangePassword(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('password.errFailed'));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="change-pw-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-md overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <h2 id="change-pw-title" className="font-display text-base font-semibold text-slate-900">
            {t('password.title')}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('password.closeModal')}
            className="p-1.5 text-slate-500 hover:text-slate-900 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-xs text-red-800">
              {error}
            </div>
          )}

          <div>
            <label htmlFor="pw-current" className="block text-xs font-medium text-slate-700 mb-1">
              {t('password.currentLabel')}
            </label>
            <input
              id="pw-current"
              type="password"
              required
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>

          <div>
            <label htmlFor="pw-new" className="block text-xs font-medium text-slate-700 mb-1">
              {t('password.newLabel', { min: minLength })}
            </label>
            <input
              id="pw-new"
              type="password"
              required
              minLength={minLength}
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>

          <div>
            <label htmlFor="pw-confirm" className="block text-xs font-medium text-slate-700 mb-1">
              {t('password.confirmLabel')}
            </label>
            <input
              id="pw-confirm"
              type="password"
              required
              minLength={minLength}
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>

          <div className="pt-4 border-t border-slate-200 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer"
            >
              {t('password.cancel')}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
            >
              {saving ? t('password.saving') : t('password.save')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
