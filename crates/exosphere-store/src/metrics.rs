// SPDX-License-Identifier: AGPL-3.0-only
//! The CPU and memory history behind the graphs, kept so that it survives a
//! restart. What to keep and how to thin it is the panel's business; this file
//! only stores readings and gives them back.

use rusqlite::params;

use crate::store::{Store, StoreError};

/// One reading. `server_id` is empty for the whole PC.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricRow {
    pub server_id: String,
    /// Unix seconds.
    pub t: u64,
    /// Percent of one core.
    pub cpu: f32,
    /// Bytes.
    pub memory: u64,
}

impl Store {
    /// Adds readings in one go. One for a second already stored replaces it.
    pub fn metrics_add(&mut self, rows: &[MetricRow]) -> Result<(), StoreError> {
        let tx = self.tx()?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT OR REPLACE INTO metrics (server_id, t, cpu, memory) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for r in rows {
                insert.execute(params![
                    r.server_id,
                    r.t as i64,
                    f64::from(r.cpu),
                    r.memory as i64
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The readings taken at or after `since`, by server and then time. Rows of
    /// a server that no longer exists are left out.
    pub fn metrics_since(&self, since: u64) -> Result<Vec<MetricRow>, StoreError> {
        let mut query = self.conn.prepare(
            "SELECT server_id, t, cpu, memory FROM metrics
             WHERE t >= ?1 AND (server_id = '' OR server_id IN (SELECT id FROM servers))
             ORDER BY server_id, t",
        )?;
        let rows = query.query_map(params![since as i64], |r| {
            Ok(MetricRow {
                server_id: r.get(0)?,
                t: r.get::<_, i64>(1)? as u64,
                cpu: r.get::<_, f64>(2)? as f32,
                memory: r.get::<_, i64>(3)? as u64,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Removes readings from before `before`, and those of servers that no
    /// longer exist. How many rows went.
    pub fn metrics_prune(&mut self, before: u64) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "DELETE FROM metrics
             WHERE t < ?1 OR (server_id <> '' AND server_id NOT IN (SELECT id FROM servers))",
            params![before as i64],
        )?)
    }
}
