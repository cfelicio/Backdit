//! Bandwidth usage persistence operations (Phase 12).

use super::{
    MetadataDb, MetadataError, TABLE_BANDWIDTH_USAGE,
    envelope::{Record, deserialize, serialize},
};
use crate::bandwidth::tracker::{BANDWIDTH_USAGE_KEY, BandwidthUsageRecord};
use redb::{ReadableDatabase, ReadableTable};

impl Record for BandwidthUsageRecord {
    const KIND: u16 = 37;
}

impl MetadataDb {
    /// Reads the persisted bandwidth usage record from Redb.
    pub fn get_bandwidth_usage(&self) -> Result<Option<BandwidthUsageRecord>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(TABLE_BANDWIDTH_USAGE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };

        if let Some(val) = table.get(BANDWIDTH_USAGE_KEY)? {
            let record: BandwidthUsageRecord = deserialize(val.value())?;
            Ok(Some(record))
        } else {
            Ok(None)
        }
    }

    /// Persists the bandwidth usage record to Redb inside an immediate write transaction.
    pub fn set_bandwidth_usage(&self, record: &BandwidthUsageRecord) -> Result<(), MetadataError> {
        let txn = self.begin_write_critical()?;
        let mut table = txn.open_table(TABLE_BANDWIDTH_USAGE)?;
        table.insert(BANDWIDTH_USAGE_KEY, serialize(record)?.as_slice())?;
        drop(table);
        txn.commit()?;
        Ok(())
    }
}
