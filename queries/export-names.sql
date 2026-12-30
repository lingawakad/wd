-- write wd-names.csv: device names and makers, no MACs or locations
COPY (
  SELECT type,
         CASE WHEN type = 'BLE' AND length(ssid) = 18 AND regexp_matches(ssid, '^S[0-9a-f]{16}[A-Z]')
              THEN '(Tesla phone key)' ELSE ssid END AS name,
         coalesce(vendor, '') AS vendor, coalesce(device_class, '') AS device_class,
         count(*) AS devices, max(drives) AS max_drives, round(max(spread_km), 1) AS max_spread_km
  FROM networks
  WHERE ssid IS NOT NULL AND (type IN ('BLE', 'BT') OR spread_km >= 1)
  GROUP BY ALL ORDER BY type, devices DESC
) TO 'wd-names.csv' (HEADER)
