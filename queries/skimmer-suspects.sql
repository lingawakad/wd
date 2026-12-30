-- Bluetooth modules with the default names used in card skimmers (HC-05 etc.)
SELECT 'possible skimmer module (default name)' AS kind, type, ssid AS name, mac, coalesce(vendor, '') AS vendor,
       best_rssi, drives, round(est_lat, 5) AS lat, round(est_lon, 5) AS lon, CAST(last_seen AS DATE) AS last_seen
FROM networks
WHERE type IN ('BT', 'BLE')
  AND (upper(trim(ssid)) IN ('HC-03', 'HC-05', 'HC-06', 'HC-08') OR lower(trim(ssid)) = 'linvor')
ORDER BY last_seen DESC NULLS LAST
-- test: type=BT ssid=HC-05 -> possible skimmer
-- test: type=BLE ssid=linvor -> possible skimmer
-- test: type=WIFI ssid=HC-05 -> none
-- test: type=BT ssid=HC-05-Speaker -> none
