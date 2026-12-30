-- networks still on an internet provider's or router maker's default name (mappable)
WITH d AS (
  SELECT type, mac, ssid, vendor, security, last_seen,
    CASE
      WHEN regexp_matches(ssid, '^(SpectrumSetup-|MySpectrumWiFi)') THEN 'Spectrum'
      WHEN length(ssid) = 10 AND regexp_matches(ssid, '^ATT[0-9A-Za-z]{7}') THEN 'AT&T'
      WHEN length(ssid) = 6 AND regexp_matches(ssid, '^ATT[0-9]{3}') THEN 'AT&T (old 2Wire)'
      WHEN regexp_matches(ssid, '^ATT-[A-Z]{4}-[0-9]{4}') THEN 'AT&T'
      WHEN regexp_matches(ssid, '^TMOBILE-[0-9A-Z]{4}') THEN 'T-Mobile Home Internet'
      WHEN regexp_matches(ssid, '^Verizon_[0-9A-Z]{6}') OR ssid ILIKE 'Fios-%' THEN 'Verizon'
      WHEN regexp_matches(ssid, '^CenturyLink[0-9]{4}') OR ssid ILIKE 'Quantum%' OR ssid ILIKE 'Brightspeed%' THEN 'CenturyLink / Brightspeed / Quantum'
      WHEN regexp_matches(ssid, '^(GFiber|GoogleFiber)[0-9]{4}') THEN 'Google Fiber'
      WHEN ssid LIKE 'XFSETUP-%' OR (length(ssid) = 9 AND regexp_matches(ssid, '^HOME-[0-9A-F]{4}')) THEN 'Xfinity'
      WHEN ssid ILIKE 'STARLINK%' THEN 'Starlink'
      WHEN regexp_matches(ssid, '^(TG|DG|TC)[0-9]{4}[A-Z0-9]{3}') AND (vendor ILIKE 'Commscope%' OR vendor ILIKE 'Vantiva%'
           OR vendor ILIKE 'ARRIS%' OR vendor ILIKE 'Technicolor%') THEN 'cable gateway (Arris / Technicolor)'
      WHEN regexp_matches(ssid, '^NETGEAR[0-9]{2}') OR regexp_matches(ssid, '^NETGEAR_') OR ssid LIKE 'NTGR%' THEN 'NETGEAR'
      WHEN regexp_matches(ssid, '^ORBI[0-9]{2}', 'i') THEN 'NETGEAR Orbi'
      WHEN regexp_matches(ssid, '^Linksys[0-9]{5}') THEN 'Linksys'
      WHEN ssid LIKE 'TP-Link%' THEN 'TP-Link'
      WHEN regexp_matches(ssid, '^VR[0-9]{3,4}-') AND vendor ILIKE 'TP-%' THEN 'TP-Link VR modem'
      WHEN ssid = 'ASUS' OR regexp_matches(ssid, '^ASUS_[0-9A-F]{2}') THEN 'ASUS'
    END AS provider
  FROM networks WHERE type = 'WIFI' AND ssid IS NOT NULL)
SELECT CASE WHEN provider IN ('NETGEAR', 'NETGEAR Orbi', 'Linksys', 'TP-Link', 'TP-Link VR modem', 'ASUS')
            THEN 'router left on its default name' ELSE 'internet provider default' END AS kind,
       provider, ssid AS name, type, mac, coalesce(vendor, '') AS vendor, security, CAST(last_seen AS DATE) AS last_seen
FROM d WHERE provider IS NOT NULL
ORDER BY kind, provider, last_seen DESC NULLS LAST
-- test: ssid=SpectrumSetup-A1 -> Spectrum
-- test: ssid=ATT9x8Y7z6 -> AT&T
-- test: ssid=HOME-1A2B -> Xfinity
-- test: ssid=HOME-1A2B3 -> none
-- test: ssid=xfinitywifi -> none
-- test: ssid=NETGEAR42 -> router left on its default name
-- test: ssid=MyNetwork -> none
