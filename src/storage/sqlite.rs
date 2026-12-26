use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};

use crate::error::{LanlabError, Result};
use crate::lab::simulator::ThroughputMeasurement;
use crate::network::device::{Device, DeviceStatus, MacAddr};
use crate::shaping::policies::{PolicyStatus, ShapingMode, TrafficPolicy};

/// SQLite persistence store for discovered devices, observations, policies, lab runs, and diagnostics.
/// Never stores raw packet payloads or credentials.
pub struct Storage {
    conn: Connection,
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS devices (
                ip TEXT PRIMARY KEY,
                mac TEXT,
                vendor TEXT,
                hostname TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                status TEXT NOT NULL,
                is_gateway INTEGER NOT NULL,
                interface TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS device_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                mac TEXT,
                status TEXT NOT NULL,
                observed_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS policies (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                target TEXT NOT NULL,
                download_limit_bps INTEGER NOT NULL,
                upload_limit_bps INTEGER NOT NULL,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                verified_download_bps REAL,
                verified_upload_bps REAL,
                notes TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS lab_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scenario TEXT NOT NULL,
                target_bps INTEGER NOT NULL,
                unshaped_bps REAL NOT NULL,
                shaped_bps REAL NOT NULL,
                bytes_transferred INTEGER NOT NULL,
                error_pct REAL NOT NULL,
                verified INTEGER NOT NULL,
                ran_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS diagnostics_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                summary TEXT NOT NULL,
                ran_at TEXT NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    pub fn upsert_devices(&self, devices: &[Device]) -> Result<()> {
        for d in devices {
            let mac_str = d.mac.map(|m| m.to_string());
            self.conn.execute(
                r#"
                INSERT INTO devices (ip, mac, vendor, hostname, first_seen, last_seen, status, is_gateway, interface)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(ip) DO UPDATE SET
                    mac = COALESCE(excluded.mac, devices.mac),
                    vendor = COALESCE(excluded.vendor, devices.vendor),
                    hostname = COALESCE(excluded.hostname, devices.hostname),
                    last_seen = excluded.last_seen,
                    status = excluded.status,
                    is_gateway = excluded.is_gateway,
                    interface = excluded.interface
                "#,
                params![
                    d.ip.to_string(),
                    mac_str,
                    d.vendor,
                    d.hostname,
                    d.first_seen.to_rfc3339(),
                    d.last_seen.to_rfc3339(),
                    d.status.to_string(),
                    if d.is_gateway { 1 } else { 0 },
                    d.interface,
                ],
            )?;

            self.conn.execute(
                "INSERT INTO device_observations (ip, mac, status, observed_at) VALUES (?1, ?2, ?3, ?4)",
                params![
                    d.ip.to_string(),
                    mac_str,
                    d.status.to_string(),
                    d.last_seen.to_rfc3339(),
                ],
            )?;
        }
        Ok(())
    }

    pub fn load_devices(&self) -> Result<Vec<Device>> {
        let mut stmt = self.conn.prepare(
            "SELECT ip, mac, vendor, hostname, first_seen, last_seen, status, is_gateway, interface FROM devices ORDER BY ip",
        )?;
        let rows = stmt.query_map([], |row| {
            let ip_str: String = row.get(0)?;
            let mac_str: Option<String> = row.get(1)?;
            let vendor: Option<String> = row.get(2)?;
            let hostname: Option<String> = row.get(3)?;
            let first_str: String = row.get(4)?;
            let last_str: String = row.get(5)?;
            let status_str: String = row.get(6)?;
            let is_gw: i64 = row.get(7)?;
            let iface: String = row.get(8)?;

            Ok((
                ip_str, mac_str, vendor, hostname, first_str, last_str, status_str, is_gw, iface,
            ))
        })?;

        let mut out = Vec::new();
        for r in rows {
            let (ip_str, mac_str, vendor, hostname, first_str, last_str, status_str, is_gw, iface) =
                r?;
            let ip: Ipv4Addr = ip_str
                .parse()
                .map_err(|_| LanlabError::Serialization(format!("bad stored IP '{ip_str}'")))?;
            let mac = mac_str.and_then(|s| MacAddr::parse(&s).ok());
            let first_seen = DateTime::parse_from_rfc3339(&first_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let last_seen = DateTime::parse_from_rfc3339(&last_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let status = match status_str.as_str() {
                "Online" => DeviceStatus::Online,
                "Offline" => DeviceStatus::Offline,
                _ => DeviceStatus::Unknown,
            };
            out.push(Device {
                ip,
                mac,
                vendor,
                hostname,
                first_seen,
                last_seen,
                status,
                is_gateway: is_gw != 0,
                interface: iface,
            });
        }
        Ok(out)
    }

    pub fn save_policy(&self, p: &TrafficPolicy) -> Result<()> {
        let mode_str = match p.mode {
            ShapingMode::RouterManaged => "router",
            ShapingMode::MacOsGateway => "gateway",
            ShapingMode::IsolatedLab => "lab",
        };
        self.conn.execute(
            r#"
            INSERT INTO policies (id, name, target, download_limit_bps, upload_limit_bps, mode, status, created_at, verified_download_bps, verified_upload_bps, notes)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                target = excluded.target,
                download_limit_bps = excluded.download_limit_bps,
                upload_limit_bps = excluded.upload_limit_bps,
                mode = excluded.mode,
                status = excluded.status,
                verified_download_bps = excluded.verified_download_bps,
                verified_upload_bps = excluded.verified_upload_bps,
                notes = excluded.notes
            "#,
            params![
                p.id,
                p.name,
                p.target.to_string(),
                p.download_limit_bps as i64,
                p.upload_limit_bps as i64,
                mode_str,
                p.status.to_string(),
                p.created_at.to_rfc3339(),
                p.verified_download_bps,
                p.verified_upload_bps,
                p.notes,
            ],
        )?;
        Ok(())
    }

    pub fn load_policies(&self) -> Result<Vec<TrafficPolicy>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, target, download_limit_bps, upload_limit_bps, mode, status, created_at, verified_download_bps, verified_upload_bps, notes FROM policies ORDER BY created_at",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<f64>>(8)?,
                row.get::<_, Option<f64>>(9)?,
                row.get::<_, String>(10)?,
            ))
        })?;

        let mut out = Vec::new();
        for r in rows {
            let (id, name, target_s, dl, ul, mode_s, status_s, created_s, v_dl, v_ul, notes) = r?;
            let target: IpAddr = target_s.parse().map_err(|_| {
                LanlabError::Serialization(format!("bad policy target '{target_s}'"))
            })?;
            let mode = match mode_s.as_str() {
                "router" => ShapingMode::RouterManaged,
                "gateway" => ShapingMode::MacOsGateway,
                _ => ShapingMode::IsolatedLab,
            };
            let status = match status_s.as_str() {
                "Validated" => PolicyStatus::Validated,
                "Applied" => PolicyStatus::Applied,
                "Verified" => PolicyStatus::Verified,
                "Unsupported" => PolicyStatus::Unsupported,
                _ => PolicyStatus::Configured,
            };
            let created_at = DateTime::parse_from_rfc3339(&created_s)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());

            out.push(TrafficPolicy {
                id,
                name,
                target,
                download_limit_bps: dl.max(0) as u64,
                upload_limit_bps: ul.max(0) as u64,
                mode,
                status,
                created_at,
                verified_download_bps: v_dl,
                verified_upload_bps: v_ul,
                notes,
            });
        }
        Ok(out)
    }

    pub fn delete_policy(&self, id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM policies WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn record_lab_run(&self, scenario: &str, m: &ThroughputMeasurement) -> Result<()> {
        self.conn.execute(
            "INSERT INTO lab_runs (scenario, target_bps, unshaped_bps, shaped_bps, bytes_transferred, error_pct, verified, ran_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                scenario,
                m.target_bps as i64,
                m.unshaped_bps,
                m.shaped_bps,
                m.bytes_transferred as i64,
                m.error_pct,
                if m.verified { 1 } else { 0 },
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn record_diagnostics_run(&self, summary: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO diagnostics_runs (summary, ran_at) VALUES (?1, ?2)",
            params![summary, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn observation_count(&self) -> Result<usize> {
        let count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM device_observations", [], |r| r.get(0))?;
        Ok(count.max(0) as usize)
    }
}
