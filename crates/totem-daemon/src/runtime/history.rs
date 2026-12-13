//! The recorder remains the sole history store. Read in descending order to keep
//! the most recent matches under a cap, then restore stable timestamp/sequence order.
use chrono::{DateTime, Utc};
use std::sync::Arc;
use totem_adapter_flow::proposal::{History, Page};
use totem_adapter_recorder::{QueryOrder, RecorderQueryRequest, RecorderStore};
use totem_core::Event;

pub(super) struct Recorded(pub Arc<RecorderStore>);

impl std::fmt::Debug for Recorded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Recorded")
    }
}

impl History for Recorded {
    fn read(
        &self,
        from: Option<DateTime<Utc>>,
        to: DateTime<Utc>,
        limit: usize,
        accepts: &dyn Fn(&Event) -> bool,
    ) -> Result<Page, String> {
        let request = RecorderQueryRequest {
            from,
            to: Some(to),
            limit: Some(limit),
            order: QueryOrder::Desc,
            ..Default::default()
        };
        let mut page = self
            .0
            .query_scoped(&request, &accepts)
            .map_err(|_| "The recorder could not read this window.".to_owned())?;
        page.events.reverse();
        Ok(Page {
            events: page.events,
            truncated: page.truncated,
        })
    }
}
