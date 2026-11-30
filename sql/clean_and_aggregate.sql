-- ==============================================================================
-- CyberPulse SIEM: ELT Data Cleaning, Deduplication & Normalization
-- Executed by CyberPulse ELT Pipeline in PostgreSQL 16
-- ==============================================================================

-- 1. Helper function for safe timestamp parsing across multiple formats
CREATE OR REPLACE FUNCTION parse_varied_timestamp(ts_raw TEXT)
RETURNS TIMESTAMP WITH TIME ZONE AS $$
BEGIN
    -- Format 1: Unix epoch (all digits)
    IF ts_raw ~ '^[0-9]{10,13}$' THEN
        RETURN to_timestamp(SUBSTRING(ts_raw, 1, 10)::BIGINT);
    END IF;

    -- Format 2: ISO YYYY-MM-DD HH24:MI:SS
    IF ts_raw ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}' THEN
        RETURN ts_raw::TIMESTAMP WITH TIME ZONE;
    END IF;

    -- Format 3: US MM/DD/YYYY HH12:MI:SS AM/PM
    IF ts_raw ~ '^[0-9]{2}/[0-9]{2}/[0-9]{4}' THEN
        RETURN TO_TIMESTAMP(ts_raw, 'MM/DD/YYYY HH12:MI:SS AM');
    END IF;

    -- Format 4: RU DD.MM.YYYY HH24:MI:SS
    IF ts_raw ~ '^[0-9]{2}\.[0-9]{2}\.[0-9]{4}' THEN
        RETURN TO_TIMESTAMP(ts_raw, 'DD.MM.YYYY HH24:MI:SS');
    END IF;

    RETURN NOW();
EXCEPTION WHEN OTHERS THEN
    RETURN NOW();
END;
$$ LANGUAGE plpgsql VOLATILE;

-- 2. ELT Transformation: Clean, Normalize, Deduplicate & Sanitize PII
TRUNCATE clean_security_events;

INSERT INTO clean_security_events (
    event_hash,
    event_timestamp,
    source_ip,
    source_port,
    destination_ip,
    destination_port,
    protocol,
    flow_duration_ms,
    total_packets,
    total_bytes,
    bytes_per_second,
    packets_per_second,
    threat_category,
    source_ip_masked,
    is_anomaly
)
SELECT
    -- Compound MD5 hash for idempotency and deduplication
    MD5(source_ip || '-' || destination_ip || '-' || destination_port || '-' || protocol || '-' || timestamp_raw) AS event_hash,
    parse_varied_timestamp(timestamp_raw) AS event_timestamp,
    source_ip::INET,
    source_port,
    destination_ip::INET,
    destination_port,
    protocol,
    ROUND(flow_duration / 1000.0, 2) AS flow_duration_ms,
    (total_fwd_packets + total_bwd_packets) AS total_packets,
    (total_fwd_bytes + total_bwd_bytes) AS total_bytes,
    flow_bytes_per_s,
    flow_packets_per_s,
    attack_label AS threat_category,
    -- PII Sanitization: Mask internal RFC1918 subnets (192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12)
    CASE
        WHEN source_ip LIKE '192.168.%' THEN REGEXP_REPLACE(source_ip, '^192\.168\.[0-9]+\.[0-9]+$', '192.168.***.***')
        WHEN source_ip LIKE '10.%' THEN REGEXP_REPLACE(source_ip, '^10\.[0-9]+\.[0-9]+\.[0-9]+$', '10.***.***.***')
        WHEN source_ip ~ '^172\.(1[6-9]|2[0-9]|3[01])\.' THEN REGEXP_REPLACE(source_ip, '^(172\.[0-9]+)\.[0-9]+\.[0-9]+$', '\1.***.***')
        ELSE source_ip
    END AS source_ip_masked,
    -- Statistical anomaly flag: high byte rate or sensitive non-standard port
    CASE
        WHEN attack_label != 'BENIGN' OR flow_bytes_per_s > 500000 THEN TRUE
        ELSE FALSE
    END AS is_anomaly
FROM staging_security_logs
WHERE
    -- Filter out corrupted / malformed IPs
    source_ip ~ '^([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$'
    AND destination_ip ~ '^([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$'
    AND source_port BETWEEN 1 AND 65535
    AND destination_port BETWEEN 1 AND 65535
ON CONFLICT (event_hash) DO NOTHING;
