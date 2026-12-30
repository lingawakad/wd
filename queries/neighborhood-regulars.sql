-- devices on 4+ days that never move: your baseline
SELECT type, coalesce(ssid, '') AS name, mac, coalesce(vendor, bt_company, '') AS maker,
       drive_days, spread_km, CAST(first_seen AS DATE) AS first_seen, CAST(last_seen AS DATE) AS last_seen
FROM networks
WHERE drive_days >= 4 AND spread_km < 0.3
ORDER BY drive_days DESC, n_sightings DESC LIMIT 40
