-- Optional cloud table for WIR alert summaries (Supabase / PostgreSQL)
create table if not exists wir_alerts (
    alert_uid       uuid primary key,
    sensor_id       text,
    alert_type      text,
    severity        text,
    source_ip       text,
    target_ip       text,
    distinct_ports  integer,
    event_count     integer,
    first_seen      timestamptz,
    last_seen       timestamptz,
    status          text
);
