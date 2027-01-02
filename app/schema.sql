-- NODE schema. Every statement is idempotent so it can run on each start.
CREATE TABLE IF NOT EXISTS users (
  id serial PRIMARY KEY, username text UNIQUE NOT NULL, full_name text DEFAULT '',
  pw_hash text NOT NULL, role text NOT NULL DEFAULT 'viewer' CHECK (role IN ('viewer','operator','admin')),
  active boolean NOT NULL DEFAULT true, must_change boolean NOT NULL DEFAULT false,
  last_login timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS api_tokens (
  id serial PRIMARY KEY, name text NOT NULL, token_hash text UNIQUE NOT NULL, prefix text NOT NULL,
  scope text NOT NULL DEFAULT 'read' CHECK (scope IN ('read','write')),
  created_by text, created_at timestamptz NOT NULL DEFAULT now(), last_used timestamptz);
-- (the demo/simulator columns on devices are unused; leftover simulated devices are purged once at start, see main.purge_demo)
-- 'agent' tokens only accept agent reports and log ingest (installed on monitored servers).
ALTER TABLE api_tokens DROP CONSTRAINT IF EXISTS api_tokens_scope_check;
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_scope_check CHECK (scope IN ('read','write','agent'));
CREATE TABLE IF NOT EXISTS settings (key text PRIMARY KEY, value jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS credentials (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, kind text NOT NULL CHECK (kind IN ('snmp','ssh')),
  data_enc text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS os_profiles (
  key text PRIMARY KEY, name text NOT NULL, backup_cmd text NOT NULL DEFAULT '',
  paging_cmd text NOT NULL DEFAULT '', enter_cfg text NOT NULL DEFAULT '', exit_cfg text NOT NULL DEFAULT '',
  save_cmd text NOT NULL DEFAULT '', readonly_prefixes text NOT NULL DEFAULT 'show,display,get,print,ping,traceroute',
  quick_cmds jsonb NOT NULL DEFAULT '[]', cpu_oid text DEFAULT '', mem_oid text DEFAULT '');
CREATE TABLE IF NOT EXISTS vendor_map (
  enterprise int PRIMARY KEY, vendor text NOT NULL, os_profile text REFERENCES os_profiles(key));
CREATE TABLE IF NOT EXISTS devices (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, ip text NOT NULL, vendor text DEFAULT '', model text DEFAULT '',
  os_profile text DEFAULT 'generic', role text NOT NULL DEFAULT 'other', site text NOT NULL DEFAULT 'Default',
  snmp_cred int REFERENCES credentials(id) ON DELETE SET NULL, ssh_cred int REFERENCES credentials(id) ON DELETE SET NULL,
  ssh_port int NOT NULL DEFAULT 22, telnet_port int NOT NULL DEFAULT 23, web_url text DEFAULT '',
  enabled boolean NOT NULL DEFAULT true, simulated boolean NOT NULL DEFAULT false, sim_down boolean NOT NULL DEFAULT false, sim_mode text NOT NULL DEFAULT 'power',
  sys_descr text DEFAULT '', sys_name text DEFAULT '', sys_oid text DEFAULT '', uptime_s bigint,
  status text NOT NULL DEFAULT 'unknown', fail_count int NOT NULL DEFAULT 0, last_seen timestamptz, last_poll timestamptz,
  notes text DEFAULT '', tags text[] DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS devices_site ON devices(site);
CREATE TABLE IF NOT EXISTS interfaces (
  id serial PRIMARY KEY, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, if_index int NOT NULL,
  name text DEFAULT '', descr text DEFAULT '', alias text DEFAULT '', speed_bps bigint DEFAULT 0, mac text DEFAULT '',
  admin_up boolean DEFAULT true, oper_up boolean DEFAULT true, updated_at timestamptz DEFAULT now(),
  UNIQUE(device_id, if_index));
CREATE TABLE IF NOT EXISTS metrics (ts timestamptz NOT NULL, device_id int NOT NULL, key text NOT NULL, value double precision NOT NULL);
CREATE INDEX IF NOT EXISTS metrics_dev_key_ts ON metrics(device_id, key, ts DESC);
CREATE INDEX IF NOT EXISTS metrics_ts ON metrics(ts);
CREATE TABLE IF NOT EXISTS links (
  id serial PRIMARY KEY, a_dev int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, a_port text NOT NULL DEFAULT '',
  b_dev int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, b_port text NOT NULL DEFAULT '',
  proto text NOT NULL DEFAULT 'lldp', first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
  UNIQUE(a_dev, a_port, b_dev, b_port), CHECK (a_dev < b_dev OR (a_dev = b_dev)));
CREATE TABLE IF NOT EXISTS unmanaged_neighbors (
  id serial PRIMARY KEY, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, local_port text DEFAULT '',
  remote_name text DEFAULT '', remote_port text DEFAULT '', remote_ip text DEFAULT '', remote_mac text DEFAULT '',
  proto text DEFAULT 'lldp', last_seen timestamptz DEFAULT now(), UNIQUE(device_id, local_port, remote_name, remote_port));
CREATE TABLE IF NOT EXISTS device_events (
  id bigserial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), device_id int REFERENCES devices(id) ON DELETE CASCADE,
  kind text NOT NULL, detail text DEFAULT '', data jsonb DEFAULT '{}');
CREATE INDEX IF NOT EXISTS events_dev_ts ON device_events(device_id, ts DESC);
CREATE TABLE IF NOT EXISTS alerts (
  id serial PRIMARY KEY, device_id int REFERENCES devices(id) ON DELETE CASCADE, kind text NOT NULL, port text DEFAULT '',
  severity text NOT NULL CHECK (severity IN ('critical','warning','info')), title text NOT NULL, fingerprint text NOT NULL,
  state text NOT NULL DEFAULT 'open' CHECK (state IN ('open','ack','resolved')),
  opened_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), resolved_at timestamptz,
  ack_by text, suppressed_by int, value double precision, analysis jsonb NOT NULL DEFAULT '{}');
CREATE UNIQUE INDEX IF NOT EXISTS alerts_open_fp ON alerts(fingerprint) WHERE state <> 'resolved';
CREATE INDEX IF NOT EXISTS alerts_state ON alerts(state, opened_at DESC);
CREATE TABLE IF NOT EXISTS insights (
  id serial PRIMARY KEY, fingerprint text UNIQUE NOT NULL, kind text NOT NULL, device_id int REFERENCES devices(id) ON DELETE CASCADE,
  severity text NOT NULL DEFAULT 'info', title text NOT NULL, detail jsonb NOT NULL DEFAULT '{}',
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(), active boolean NOT NULL DEFAULT true);
CREATE TABLE IF NOT EXISTS config_snapshots (
  id serial PRIMARY KEY, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, taken_at timestamptz NOT NULL DEFAULT now(),
  taken_by text DEFAULT 'system', source text DEFAULT 'manual', sha text NOT NULL, size int NOT NULL, content text NOT NULL);
CREATE INDEX IF NOT EXISTS snap_dev ON config_snapshots(device_id, taken_at DESC);
CREATE TABLE IF NOT EXISTS config_templates (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, os_profile text DEFAULT '', body text NOT NULL, notes text DEFAULT '',
  updated_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS config_jobs (
  id serial PRIMARY KEY, name text NOT NULL, kind text NOT NULL, commands text NOT NULL, device_ids int[] NOT NULL,
  status text NOT NULL DEFAULT 'running', started_by text, started_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz,
  results jsonb NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS config_rules (
  id serial PRIMARY KEY, name text NOT NULL, os_profile text DEFAULT '', pattern text NOT NULL,
  must_match boolean NOT NULL DEFAULT true, severity text DEFAULT 'warning');
CREATE TABLE IF NOT EXISTS notify_channels (
  id serial PRIMARY KEY, name text NOT NULL, kind text NOT NULL CHECK (kind IN ('webhook','email')),
  config jsonb NOT NULL DEFAULT '{}', min_severity text NOT NULL DEFAULT 'warning', enabled boolean NOT NULL DEFAULT true);
CREATE TABLE IF NOT EXISTS audit (
  id bigserial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), username text, action text NOT NULL, target text DEFAULT '',
  detail text DEFAULT '', ip text DEFAULT '');
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts DESC);

-- v1.1: device classes, IPAM, team and shift roster.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS category text NOT NULL DEFAULT 'network';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS check_port int;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS rdp_port int NOT NULL DEFAULT 3389;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS mac text DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS vlan int;
CREATE INDEX IF NOT EXISTS devices_cat ON devices(category);
CREATE TABLE IF NOT EXISTS vlans (
  id serial PRIMARY KEY, vlan_id int NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094), name text NOT NULL, site text NOT NULL DEFAULT '', note text DEFAULT '',
  UNIQUE(vlan_id, site));
CREATE TABLE IF NOT EXISTS subnets (
  id serial PRIMARY KEY, cidr cidr UNIQUE NOT NULL, name text NOT NULL, vlan_id int, gateway text DEFAULT '', site text DEFAULT '', purpose text DEFAULT '', note text DEFAULT '');
CREATE TABLE IF NOT EXISTS ips (
  id serial PRIMARY KEY, ip inet UNIQUE NOT NULL, hostname text DEFAULT '', mac text DEFAULT '',
  status text NOT NULL DEFAULT 'used' CHECK (status IN ('used','reserved','discovered')),
  device_id int REFERENCES devices(id) ON DELETE SET NULL, note text DEFAULT '', source text DEFAULT 'manual',
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz);
CREATE TABLE IF NOT EXISTS teams (code text PRIMARY KEY, label text NOT NULL, rotation_offset int NOT NULL DEFAULT 0, sort int NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS shifts (no int PRIMARY KEY, code text UNIQUE NOT NULL, name text NOT NULL, start_hour int NOT NULL CHECK (start_hour BETWEEN 0 AND 23));
CREATE TABLE IF NOT EXISTS duty_cfg (
  id int PRIMARY KEY DEFAULT 1 CHECK (id = 1), pattern text NOT NULL, anchor date NOT NULL, team_step int NOT NULL, off_code text NOT NULL, tz_offset real NOT NULL);
ALTER TABLE users ADD COLUMN IF NOT EXISTS team_code text DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS duty_team text DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS duty_shift text DEFAULT '';

-- v1.2: personnel, custom roles (adopted from ITOC Dashboard: person, person groups, role).
CREATE TABLE IF NOT EXISTS roles (
  key text PRIMARY KEY, label text NOT NULL, description text DEFAULT '', base text NOT NULL DEFAULT 'viewer' CHECK (base IN ('viewer','operator','admin')),
  menus text[] NOT NULL DEFAULT '{*}', scope text NOT NULL DEFAULT 'all' CHECK (scope IN ('all','own')), sort int NOT NULL DEFAULT 0);
ALTER TABLE users ADD COLUMN IF NOT EXISTS role_key text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS site text DEFAULT '';
CREATE TABLE IF NOT EXISTS person_groups (
  key text PRIMARY KEY, label text NOT NULL, unit text NOT NULL, kind text NOT NULL DEFAULT 'shift' CHECK (kind IN ('shift','office','branch')),
  days int[] DEFAULT '{}', day_text text DEFAULT '', start_time text DEFAULT '', end_time text DEFAULT '', sort int NOT NULL DEFAULT 0);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS ticket_ref text DEFAULT '';
CREATE TABLE IF NOT EXISTS people (
  id serial PRIMARY KEY, name text NOT NULL, unit text NOT NULL DEFAULT '', job text DEFAULT '', team_code text DEFAULT '', branch text DEFAULT '', phone text DEFAULT '',
  username text DEFAULT '', is_coordinator boolean NOT NULL DEFAULT false, is_shared boolean NOT NULL DEFAULT false, active boolean NOT NULL DEFAULT true, note text DEFAULT '');
ALTER TABLE people ADD COLUMN IF NOT EXISTS sys_name text DEFAULT '';
ALTER TABLE people ADD COLUMN IF NOT EXISTS exclude_rank boolean NOT NULL DEFAULT false;

-- ===== 1.5: error codes, CMDB, SIEM, NetFlow, application and server monitoring =====
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS code text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS alerts_code ON alerts(code);

ALTER TABLE devices ADD COLUMN IF NOT EXISTS owner text DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS location text DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS serial text DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS asset_tag text DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS supplier text DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS purchase_date date;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS warranty_end date;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS lifecycle text NOT NULL DEFAULT 'active';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS criticality text NOT NULL DEFAULT 'medium';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS environment text NOT NULL DEFAULT 'production';
CREATE TABLE IF NOT EXISTS services (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, description text DEFAULT '', owner text DEFAULT '', criticality text NOT NULL DEFAULT 'medium', created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS service_members (
  service_id int NOT NULL REFERENCES services(id) ON DELETE CASCADE, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, PRIMARY KEY (service_id, device_id));
CREATE TABLE IF NOT EXISTS ci_links (
  id serial PRIMARY KEY, from_dev int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, to_dev int NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  rel text NOT NULL DEFAULT 'depends_on', note text DEFAULT '', UNIQUE (from_dev, to_dev, rel), CHECK (from_dev <> to_dev));

CREATE TABLE IF NOT EXISTS events (
  id bigserial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), src_ip text NOT NULL DEFAULT '', device_id int REFERENCES devices(id) ON DELETE SET NULL,
  source text NOT NULL DEFAULT 'syslog', facility int, severity int NOT NULL DEFAULT 6, host text DEFAULT '', app text DEFAULT '', message text NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS events_dev ON events(device_id, ts DESC);
CREATE TABLE IF NOT EXISTS siem_rules (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, enabled boolean NOT NULL DEFAULT true, pattern text NOT NULL DEFAULT '', is_regex boolean NOT NULL DEFAULT true,
  max_sev int, threshold int NOT NULL DEFAULT 1, window_s int NOT NULL DEFAULT 300, alert_sev text NOT NULL DEFAULT 'warning', tag text DEFAULT '',
  description text DEFAULT '', hits bigint NOT NULL DEFAULT 0, last_hit timestamptz);

CREATE TABLE IF NOT EXISTS flows (
  ts timestamptz NOT NULL, exporter text NOT NULL, device_id int REFERENCES devices(id) ON DELETE SET NULL, src text NOT NULL, dst text NOT NULL,
  dport int NOT NULL DEFAULT 0, proto int NOT NULL DEFAULT 0, in_if int NOT NULL DEFAULT 0, out_if int NOT NULL DEFAULT 0, bytes bigint NOT NULL DEFAULT 0, pkts bigint NOT NULL DEFAULT 0, flows int NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS flows_ts ON flows(ts DESC);
CREATE INDEX IF NOT EXISTS flows_src ON flows(src, ts DESC);
CREATE INDEX IF NOT EXISTS flows_dst ON flows(dst, ts DESC);

CREATE TABLE IF NOT EXISTS app_checks (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, kind text NOT NULL DEFAULT 'http' CHECK (kind IN ('http','tcp','dns','tls')),
  target text NOT NULL, expect text NOT NULL DEFAULT '', verify_tls boolean NOT NULL DEFAULT true, interval_s int NOT NULL DEFAULT 60, timeout_s int NOT NULL DEFAULT 8, warn_ms int NOT NULL DEFAULT 2000,
  enabled boolean NOT NULL DEFAULT true, last_ok boolean, last_ms double precision, last_at timestamptz, last_detail text DEFAULT '', fails int NOT NULL DEFAULT 0, tls_days int);
CREATE TABLE IF NOT EXISTS app_results (ts timestamptz NOT NULL DEFAULT now(), check_id int NOT NULL REFERENCES app_checks(id) ON DELETE CASCADE, ok boolean NOT NULL, ms double precision, detail text DEFAULT '');
CREATE INDEX IF NOT EXISTS app_results_chk ON app_results(check_id, ts DESC);
CREATE TABLE IF NOT EXISTS server_state (
  device_id int PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, ts timestamptz NOT NULL DEFAULT now(), agent text DEFAULT '', os text DEFAULT '', hostname text DEFAULT '', uptime_s bigint, cpus int,
  cpu double precision, mem double precision, swap double precision, load1 double precision, mem_total bigint, disks jsonb NOT NULL DEFAULT '[]', procs jsonb NOT NULL DEFAULT '[]', services jsonb NOT NULL DEFAULT '[]', net jsonb NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS server_watch (device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, name text NOT NULL, PRIMARY KEY (device_id, name));

-- ===== 1.6: maintenance windows =====
CREATE TABLE IF NOT EXISTS maintenance (
  id serial PRIMARY KEY, name text NOT NULL, start_at timestamptz NOT NULL, end_at timestamptz NOT NULL, site text NOT NULL DEFAULT '', device_ids int[] NOT NULL DEFAULT '{}',
  note text DEFAULT '', created_by text DEFAULT '', created_at timestamptz NOT NULL DEFAULT now());

-- ===== 1.7: sites (branches) with a region =====
CREATE TABLE IF NOT EXISTS sites (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, region text NOT NULL DEFAULT '', segment text NOT NULL DEFAULT '', address text DEFAULT '', contact text DEFAULT '', note text DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now());

-- ===== 1.9: flagged interfaces =====
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS flagged boolean NOT NULL DEFAULT false;
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS purpose text NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS auto_checked boolean NOT NULL DEFAULT false;

-- ===== 2.1: committed bandwidth, people per site, dashboards =====
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS bw_bps bigint;
ALTER TABLE people ADD COLUMN IF NOT EXISTS site text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS dashboards (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, mode text NOT NULL DEFAULT 'any' CHECK (mode IN ('site','all','any')), widgets jsonb NOT NULL DEFAULT '[]',
  updated_by text DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now());

-- ===== 2.2: clients per site =====
CREATE TABLE IF NOT EXISTS clients (
  id bigserial PRIMARY KEY, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, site text NOT NULL DEFAULT '', ip inet NOT NULL, mac text NOT NULL, iface text DEFAULT '',
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(), UNIQUE (device_id, ip));
CREATE INDEX IF NOT EXISTS clients_site ON clients(site, last_seen DESC);
CREATE TABLE IF NOT EXISTS client_counts (ts timestamptz NOT NULL DEFAULT now(), site text NOT NULL, n int NOT NULL);
CREATE INDEX IF NOT EXISTS client_counts_ts ON client_counts(site, ts DESC);

ALTER TABLE clients ADD COLUMN IF NOT EXISTS purpose text NOT NULL DEFAULT '';

-- ===== 2.3: site location, integrations (Panorama API, Ruckus vSZ), Wi-Fi =====
ALTER TABLE sites ADD COLUMN IF NOT EXISTS code text NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS lat double precision;
ALTER TABLE sites ADD COLUMN IF NOT EXISTS lon double precision;
ALTER TABLE sites ADD COLUMN IF NOT EXISTS aliases text[] NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS integrations (
  id serial PRIMARY KEY, name text UNIQUE NOT NULL, kind text NOT NULL, url text NOT NULL, verify_tls boolean NOT NULL DEFAULT true, enabled boolean NOT NULL DEFAULT true,
  interval_min int NOT NULL DEFAULT 5, data_enc text NOT NULL DEFAULT '', options jsonb NOT NULL DEFAULT '{}', cursor jsonb NOT NULL DEFAULT '{}',
  last_ok boolean, last_at timestamptz, last_detail text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS wifi_aps (mac text PRIMARY KEY, name text, zone text, ap_group text, status text, model text, ip text, clients int NOT NULL DEFAULT 0, firmware text, site text NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS wifi_clients (mac text PRIMARY KEY, ip text, username text, hostname text, ssid text, ap_name text, ap_mac text, zone text, site text NOT NULL DEFAULT '', os text, rssi int, vlan int, started_at timestamptz);
CREATE TABLE IF NOT EXISTS wifi_counts (ts timestamptz NOT NULL DEFAULT now(), site text NOT NULL DEFAULT '', n int NOT NULL);
CREATE INDEX IF NOT EXISTS wifi_clients_site ON wifi_clients(site);
-- 2.4: logins and bookmarks that belong to one account (never shared, never tied to a role)
CREATE TABLE IF NOT EXISTS user_creds (id serial PRIMARY KEY, user_id int NOT NULL REFERENCES users(id) ON DELETE CASCADE, device_id int REFERENCES devices(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('ssh','rdp')), data_enc text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS user_creds_one ON user_creds(user_id, kind, coalesce(device_id, 0));

-- 2.5: SSH TOFU host key pinning & flow query index
ALTER TABLE devices ADD COLUMN IF NOT EXISTS ssh_host_key text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS flows_dev_ts ON flows(device_id, ts DESC);
CREATE TABLE IF NOT EXISTS bookmarks (id serial PRIMARY KEY, user_id int NOT NULL REFERENCES users(id) ON DELETE CASCADE, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('ssh','rdp')), created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (user_id, device_id, kind));
ALTER TABLE devices ADD COLUMN IF NOT EXISTS firmware text DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS inventory_at timestamptz;
CREATE TABLE IF NOT EXISTS device_sensors (
  device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  idx text NOT NULL,
  kind text NOT NULL DEFAULT 'other',
  name text NOT NULL,
  value double precision,
  unit text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'ok',
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (device_id, idx)
);
CREATE INDEX IF NOT EXISTS device_sensors_dev ON device_sensors(device_id);
CREATE TABLE IF NOT EXISTS ssh_sessions (
  id serial PRIMARY KEY,
  device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  username text NOT NULL,
  ssh_user text NOT NULL DEFAULT '',
  proto text NOT NULL DEFAULT 'ssh',
  client_ip text NOT NULL DEFAULT '',
  started_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  cmd_count int NOT NULL DEFAULT 0,
  config_touched boolean NOT NULL DEFAULT false,
  commands jsonb NOT NULL DEFAULT '[]',
  transcript_enc text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ssh_sessions_dev ON ssh_sessions(device_id, started_at DESC);
CREATE INDEX IF NOT EXISTS ssh_sessions_ts ON ssh_sessions(started_at DESC);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS diagnostics text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret_enc text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS session_epoch int NOT NULL DEFAULT 1;
CREATE TABLE IF NOT EXISTS shift_handovers (
  id serial PRIMARY KEY,
  site text NOT NULL DEFAULT '',
  shift text NOT NULL DEFAULT '',
  author text NOT NULL,
  summary text NOT NULL,
  ongoing text NOT NULL DEFAULT '',
  actions text NOT NULL DEFAULT '',
  priority text NOT NULL DEFAULT 'normal',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS shift_handovers_ts ON shift_handovers(created_at DESC);
ALTER TABLE config_snapshots ADD COLUMN IF NOT EXISTS is_golden boolean NOT NULL DEFAULT false;
ALTER TABLE links ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT '';
ALTER TABLE links ADD COLUMN IF NOT EXISTS link_type text NOT NULL DEFAULT 'data';
ALTER TABLE links ADD COLUMN IF NOT EXISTS src_dev int;
CREATE TABLE IF NOT EXISTS site_links (
  id serial PRIMARY KEY,
  a_site text NOT NULL,
  b_site text NOT NULL,
  link_type text NOT NULL DEFAULT 'sdwan',
  label text NOT NULL DEFAULT '',
  bandwidth text NOT NULL DEFAULT '',
  note text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (a_site, b_site, link_type, label),
  CHECK (a_site < b_site)
);
CREATE TABLE IF NOT EXISTS soc_events (
  id bigserial PRIMARY KEY,
  ts timestamptz NOT NULL DEFAULT now(),
  source text NOT NULL DEFAULT 'panorama',
  log_type text NOT NULL DEFAULT 'threat',
  subtype text NOT NULL DEFAULT '',
  observer text NOT NULL DEFAULT '',
  device_id int REFERENCES devices(id) ON DELETE SET NULL,
  src_ip text NOT NULL DEFAULT '',
  dst_ip text NOT NULL DEFAULT '',
  src_port int,
  dst_port int,
  src_zone text NOT NULL DEFAULT '',
  dst_zone text NOT NULL DEFAULT '',
  src_country text NOT NULL DEFAULT '',
  dst_country text NOT NULL DEFAULT '',
  app text NOT NULL DEFAULT '',
  url_category text NOT NULL DEFAULT '',
  rule text NOT NULL DEFAULT '',
  threat_name text NOT NULL DEFAULT '',
  username text NOT NULL DEFAULT '',
  severity text NOT NULL DEFAULT 'low',
  action text NOT NULL DEFAULT '',
  bytes bigint NOT NULL DEFAULT 0,
  raw text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS soc_events_ts ON soc_events(ts DESC);
CREATE INDEX IF NOT EXISTS soc_events_type_ts ON soc_events(log_type, ts DESC);
CREATE INDEX IF NOT EXISTS soc_events_sev_ts ON soc_events(severity, ts DESC);
CREATE INDEX IF NOT EXISTS soc_events_obs_ts ON soc_events(observer, ts DESC);
CREATE INDEX IF NOT EXISTS soc_events_src_ip_ts ON soc_events(src_ip, ts DESC) WHERE src_ip <> '';
CREATE INDEX IF NOT EXISTS soc_events_sample_ts ON soc_events(ts DESC) WHERE source = 'sample';
CREATE INDEX IF NOT EXISTS soc_events_gp_user_ts ON soc_events(username, ts DESC) WHERE log_type = 'globalprotect' AND username <> '';
CREATE INDEX IF NOT EXISTS soc_events_prio_ts ON soc_events(ts DESC) WHERE severity IN ('critical','high','medium');
CREATE TABLE IF NOT EXISTS soc_triage (
  fp text PRIMARY KEY,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewed','escalated','false_positive')),
  note text NOT NULL DEFAULT '',
  updated_by text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS soc_edl (
  ip text PRIMARY KEY,
  reason text NOT NULL DEFAULT '',
  added_by text NOT NULL DEFAULT '',
  added_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz
);

-- 2.5: SSO identities are bound to an account by issuer and subject, not by name
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_sub text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS users_oidc_sub ON users(oidc_sub) WHERE oidc_sub <> '';
-- 2.5: sessions ended by a sign-out stay ended after a restart
CREATE TABLE IF NOT EXISTS revoked_sessions (hash text PRIMARY KEY, expires_at timestamptz NOT NULL);
-- 2.5: the open alerts handed over with a note, and who of the next shift has read it
ALTER TABLE shift_handovers ADD COLUMN IF NOT EXISTS items jsonb NOT NULL DEFAULT '[]';
ALTER TABLE shift_handovers ADD COLUMN IF NOT EXISTS read_by text NOT NULL DEFAULT '';
ALTER TABLE shift_handovers ADD COLUMN IF NOT EXISTS read_at timestamptz;
-- 2.5: daily security summary, kept after the raw logs are purged. site '*' = all sites together
CREATE TABLE IF NOT EXISTS log_daily (
  day date NOT NULL, kind text NOT NULL CHECK (kind IN ('firewall','logs')), site text NOT NULL, total bigint NOT NULL, data jsonb NOT NULL,
  complete boolean NOT NULL DEFAULT true, updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (day, kind, site));
-- 2.6: what a port is for (IP addresses, VLAN mode, aggregate) and where a neighbour's MAC address was learned
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS addrs text[] NOT NULL DEFAULT '{}';
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS vlan_mode text NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS pvid int;
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS vlans text NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS lag text NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS port_at timestamptz;
CREATE TABLE IF NOT EXISTS port_hints (device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, peer_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  port text NOT NULL, seen_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (device_id, peer_id));
-- descriptions that were cut at the first line kept a stray quote, and the software line had been taken for the model
UPDATE devices SET sys_descr=ltrim(sys_descr,'"') WHERE sys_descr LIKE '"%';
UPDATE devices SET model='' WHERE model LIKE '%Comware Platform Software%';
-- 2.6: daily checks of the shift
CREATE TABLE IF NOT EXISTS check_items (id serial PRIMARY KEY, title text NOT NULL, hint text NOT NULL DEFAULT '', sort int NOT NULL DEFAULT 0, active boolean NOT NULL DEFAULT true);
CREATE TABLE IF NOT EXISTS check_results (day date NOT NULL, shift text NOT NULL, item text NOT NULL, title text NOT NULL, status text NOT NULL CHECK (status IN ('ok','issue')), note text NOT NULL DEFAULT '',
  by_user text NOT NULL, at timestamptz NOT NULL DEFAULT now(), figures jsonb NOT NULL DEFAULT '{}', PRIMARY KEY (day, shift, item));
-- 2.6: endpoint protection (Trend Micro)
CREATE TABLE IF NOT EXISTS ep_agents (src_id int NOT NULL REFERENCES integrations(id) ON DELETE CASCADE, id text NOT NULL, name text NOT NULL DEFAULT '', ip text NOT NULL DEFAULT '', os text NOT NULL DEFAULT '', type text NOT NULL DEFAULT '',
  protection text NOT NULL DEFAULT 'unknown', sensor text NOT NULL DEFAULT '', version text NOT NULL DEFAULT '', update_state text NOT NULL DEFAULT '', policy text NOT NULL DEFAULT '', grp text NOT NULL DEFAULT '', last_seen timestamptz,
  isolated boolean NOT NULL DEFAULT false, manager text NOT NULL DEFAULT '', site text NOT NULL DEFAULT '', PRIMARY KEY (src_id, id));
CREATE TABLE IF NOT EXISTS ep_alerts (src_id int NOT NULL REFERENCES integrations(id) ON DELETE CASCADE, id text NOT NULL, title text NOT NULL, severity text NOT NULL, score int, status text NOT NULL DEFAULT '', open boolean NOT NULL DEFAULT true,
  link text NOT NULL DEFAULT '', description text NOT NULL DEFAULT '', created_at timestamptz, updated_at timestamptz, endpoints jsonb NOT NULL DEFAULT '[]', site text NOT NULL DEFAULT '', PRIMARY KEY (src_id, id));
-- 2.7: where every MAC address was learned, what changed on a port, and since when a port is unused
CREATE TABLE IF NOT EXISTS port_macs (device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, mac text NOT NULL, port text NOT NULL, vlan int,
  since timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (device_id, mac));
CREATE INDEX IF NOT EXISTS port_macs_mac ON port_macs(mac);
CREATE TABLE IF NOT EXISTS port_changes (id bigserial PRIMARY KEY, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, port text NOT NULL, field text NOT NULL,
  old text NOT NULL DEFAULT '', new text NOT NULL DEFAULT '', uplink boolean NOT NULL DEFAULT false, at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS port_changes_at ON port_changes(at DESC);
CREATE INDEX IF NOT EXISTS port_changes_dev ON port_changes(device_id, at DESC);
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS port_live boolean NOT NULL DEFAULT false;
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS last_speed bigint;
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS last_up timestamptz;
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS down_since timestamptz;
ALTER TABLE interfaces ADD COLUMN IF NOT EXISTS first_seen timestamptz NOT NULL DEFAULT now();
ALTER TABLE ep_agents ADD COLUMN IF NOT EXISTS macs text[] NOT NULL DEFAULT '{}';
ALTER TABLE ep_agents ADD COLUMN IF NOT EXISTS ips text[] NOT NULL DEFAULT '{}';

-- 2.8: calmer alerts, escalation, tickets opened by NODE
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS notified boolean NOT NULL DEFAULT true;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS reopened int NOT NULL DEFAULT 0;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS last_opened timestamptz;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalated_at timestamptz;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS ticket_tried timestamptz;
CREATE INDEX IF NOT EXISTS alerts_fp_closed ON alerts(fingerprint, resolved_at DESC) WHERE state = 'resolved';
ALTER TABLE notify_channels ADD COLUMN IF NOT EXISTS level int NOT NULL DEFAULT 1;
-- network cards seen for the first time after NODE got to know a site
CREATE TABLE IF NOT EXISTS known_macs (
  mac text PRIMARY KEY, site text NOT NULL DEFAULT '', status text NOT NULL DEFAULT 'new' CHECK (status IN ('known','new')), first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
  ip text NOT NULL DEFAULT '', vlan int, network text NOT NULL DEFAULT '', device_id int REFERENCES devices(id) ON DELETE SET NULL, port text NOT NULL DEFAULT '', note text NOT NULL DEFAULT '', by_user text NOT NULL DEFAULT '', at timestamptz);
CREATE INDEX IF NOT EXISTS known_macs_new ON known_macs(first_seen DESC) WHERE status = 'new';
CREATE TABLE IF NOT EXISTS known_sites (site text PRIMARY KEY, since timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS restore_tests (id serial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), file text NOT NULL, ok boolean NOT NULL, seconds real, tables int, rows bigint, detail text NOT NULL DEFAULT '');
-- one line per day for the monthly report; the measurements themselves are kept for a month only
CREATE TABLE IF NOT EXISTS avail_daily (day date NOT NULL, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, polls int NOT NULL, up int NOT NULL, ping_ms real, loss real, PRIMARY KEY (day, device_id));
-- half minutes in which a third of all devices failed to answer at once: the connection of NODE itself, not the sites
CREATE TABLE IF NOT EXISTS blind_rounds (at timestamptz PRIMARY KEY);
CREATE TABLE IF NOT EXISTS link_daily (day date NOT NULL, device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, port text NOT NULL, in_p95 double precision, out_p95 double precision, util_p95 real, util_max real, PRIMARY KEY (day, device_id, port));
CREATE TABLE IF NOT EXISTS device_poe (device_id int NOT NULL REFERENCES devices(id) ON DELETE CASCADE, unit int NOT NULL, power_w real NOT NULL, used_w real NOT NULL, state text NOT NULL DEFAULT '', at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (device_id, unit));

-- 2.9: notifications: groups of alert types, receivers, one queue that is also the delivery log. No foreign keys: restoring an older backup must not empty these tables.
CREATE TABLE IF NOT EXISTS notify_groups (id serial PRIMARY KEY, name text UNIQUE NOT NULL, types text[] NOT NULL DEFAULT '{}', sort int NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS notify_recipients (
  id serial PRIMARY KEY, name text NOT NULL, channel text NOT NULL CHECK (channel IN ('telegram','whatsapp','email')), target text NOT NULL,
  groups int[] NOT NULL DEFAULT '{}', sites text[] NOT NULL DEFAULT '{}', level text NOT NULL DEFAULT 'critical' CHECK (level IN ('critical','warning','info','none')),
  escalation boolean NOT NULL DEFAULT false, reports text[] NOT NULL DEFAULT '{}', enabled boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (channel, target));
CREATE TABLE IF NOT EXISTS notify_messages (
  id bigserial PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now(), kind text NOT NULL, channel text NOT NULL, recipient_id int, channel_id int, to_name text NOT NULL DEFAULT '', target text NOT NULL DEFAULT '',
  key text NOT NULL DEFAULT '', severity text NOT NULL DEFAULT 'info', subject text NOT NULL DEFAULT '', body text NOT NULL DEFAULT '', html text NOT NULL DEFAULT '', data jsonb NOT NULL DEFAULT '{}',
  status text NOT NULL DEFAULT 'queued', step int NOT NULL DEFAULT 0, attempts int NOT NULL DEFAULT 0, next_try timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL DEFAULT now() + interval '6 hours',
  sent_at timestamptz, detail text NOT NULL DEFAULT '');
ALTER TABLE notify_recipients ADD COLUMN IF NOT EXISTS commands text NOT NULL DEFAULT 'none' CHECK (commands IN ('none','read','ack'));
CREATE INDEX IF NOT EXISTS notify_messages_due ON notify_messages(channel, next_try) WHERE status IN ('queued','sending');
CREATE INDEX IF NOT EXISTS notify_messages_key ON notify_messages(recipient_id, key, id DESC);
CREATE INDEX IF NOT EXISTS notify_messages_at ON notify_messages(created_at DESC);
CREATE TABLE IF NOT EXISTS notify_state (key text PRIMARY KEY, value jsonb NOT NULL);

-- counts of the raw logs (app/logroll.py): filled as logs arrive, left out of backups
CREATE TABLE IF NOT EXISTS log_roll_state (stream text PRIMARY KEY, lo bigint NOT NULL, hi bigint NOT NULL, covered timestamptz NOT NULL, done boolean NOT NULL DEFAULT false);
CREATE TABLE IF NOT EXISTS soc_roll (
  step smallint NOT NULL, dim smallint NOT NULL, bucket timestamptz NOT NULL, observer text NOT NULL, val text NOT NULL, sample boolean NOT NULL, first_ts timestamptz NOT NULL,
  total int NOT NULL, threats int NOT NULL, critical int NOT NULL, high int NOT NULL, medium int NOT NULL, low int NOT NULL, denied int NOT NULL, blocked int NOT NULL, vpn_ok int NOT NULL, auth_fail int NOT NULL,
  failed_auth int NOT NULL, allowed_crit_high int NOT NULL, hot int NOT NULL, hot_blocked int NOT NULL, PRIMARY KEY (step, dim, bucket, observer, val, sample)
) WITH (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.02);
-- the few firewall logs that pages look at one by one (serious, VPN, failed sign-ins), without their raw text: on a slow disk picking them out of soc_events takes minutes
CREATE TABLE IF NOT EXISTS soc_pick (
  id bigint PRIMARY KEY, ts timestamptz NOT NULL, source text NOT NULL, log_type text NOT NULL, subtype text NOT NULL, observer text NOT NULL, device_id int, src_ip text NOT NULL, dst_ip text NOT NULL, src_port int, dst_port int,
  src_zone text NOT NULL, dst_zone text NOT NULL, src_country text NOT NULL, app text NOT NULL, url_category text NOT NULL, rule text NOT NULL, threat_name text NOT NULL, username text NOT NULL, severity text NOT NULL, action text NOT NULL, bytes bigint NOT NULL);
CREATE INDEX IF NOT EXISTS soc_pick_type ON soc_pick(log_type, ts DESC);
CREATE INDEX IF NOT EXISTS soc_pick_sev ON soc_pick(severity, ts DESC);
CREATE TABLE IF NOT EXISTS soc_src (
  kind text NOT NULL, bucket timestamptz NOT NULL, src_ip text NOT NULL, observer text NOT NULL, val text NOT NULL, sample boolean NOT NULL, n int NOT NULL, blocked int NOT NULL, last_ts timestamptz NOT NULL,
  PRIMARY KEY (kind, bucket, src_ip, observer, val, sample)
) WITH (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.02);
CREATE TABLE IF NOT EXISTS log_roll (
  step smallint NOT NULL, bucket timestamptz NOT NULL, device_id int NOT NULL, source text NOT NULL, severity smallint NOT NULL, app text NOT NULL, src_ip text NOT NULL, host text NOT NULL, n int NOT NULL, last_ts timestamptz NOT NULL,
  PRIMARY KEY (step, bucket, device_id, source, severity, app, src_ip, host)
) WITH (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.02);

-- last configuration backup outcome per device (manual and scheduled), so failures stay visible in Configure > Backups
CREATE TABLE IF NOT EXISTS config_backup_status (
  device_id int PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  ok boolean NOT NULL,
  error text NOT NULL DEFAULT '',
  source text NOT NULL DEFAULT 'manual',
  taken_by text NOT NULL DEFAULT 'system',
  at timestamptz NOT NULL DEFAULT now()
);
