use std::sync::Arc;

use concord_common::serve::ReloadOutcome;

use super::{ListenerRuntime, Port, Snapshot, Want};

pub(super) async fn reconcile(
    runtime: &ListenerRuntime,
    previous: Option<Port>,
    want: Arc<Want>,
    snapshot: &Arc<Snapshot>,
    dropped: &mut Vec<Port>,
) -> Option<(Arc<Want>, Port, Arc<super::Live>)> {
    let port = previous?;
    if !port.listening() {
        dropped.push(port);
        return None;
    }
    let live = runtime.live(&want, 0, &port.tasks, snapshot);
    let applied = match (&port.background, want.service.background()) {
        (Some(service), Some(next)) => {
            service.reload(next, live.cx.clone()) == ReloadOutcome::Applied
        }
        _ => false,
    };
    if applied {
        Some((want, port, live))
    } else {
        dropped.push(port);
        None
    }
}
