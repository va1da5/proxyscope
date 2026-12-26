import { Modal } from './Panels'

interface Props {
  title: string
  children: React.ReactNode
  confirmLabel: string
  danger?: boolean
  onConfirm: () => void
  onCancel: () => void
}

/** In-app confirmation dialog (used instead of window.confirm). */
export function ConfirmDialog({ title, children, confirmLabel, danger, onConfirm, onCancel }: Props) {
  return (
    <Modal title={title} onClose={onCancel} small>
      <div className="confirm-body">{children}</div>
      <div className="modal-actions">
        <span className="spacer" />
        {/* Enter must not destroy anything by accident, so dangerous dialogs start on Cancel. */}
        <button type="button" className="btn" onClick={onCancel} autoFocus={danger}>
          Cancel
        </button>
        <button type="button" className={`btn ${danger ? 'danger-solid' : 'primary'}`} onClick={onConfirm} autoFocus={!danger}>
          {confirmLabel}
        </button>
      </div>
    </Modal>
  )
}
