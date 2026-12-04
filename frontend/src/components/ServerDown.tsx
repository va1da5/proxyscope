import { createPortal } from 'react-dom'

/**
 * Shown while the ProxyScope server can't be reached. It can't be dismissed: the UI doesn't work
 * without the server. The event stream keeps retrying underneath and App hides this once it's back.
 */
export function ServerDownDialog() {
  // Outside .app, which is made inert while this is shown.
  return createPortal(
    <div className="server-down">
      <div className="modal-backdrop">
        <div className="modal" role="alertdialog" aria-modal="true" aria-labelledby="server-down-title" aria-describedby="server-down-text">
          <div className="modal-head">
            <h3 id="server-down-title">ProxyScope server is not reachable</h3>
          </div>
          <div className="modal-body confirm-body">
            <p id="server-down-text">
              The connection to the ProxyScope server at <span className="mono">{location.host}</span> was lost. The server was probably stopped or
              restarted. Start it again to continue.
            </p>
            <p className="muted small">
              <span className="dot bad" /> Trying to reconnect… This message closes and the data refreshes on its own once the server responds.
            </p>
          </div>
        </div>
      </div>
    </div>,
    document.body,
  )
}
