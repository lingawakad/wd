-- Teslas by their phone-key Bluetooth name (one name per car, from its VIN)
SELECT ssid AS phone_key_name, mac, best_rssi, drives, drive_days, spread_km,
       round(est_lat, 4) AS lat, round(est_lon, 4) AS lon, CAST(last_seen AS DATE) AS last_seen
FROM networks
WHERE type = 'BLE' AND length(ssid) = 18 AND regexp_matches(ssid, '^S[0-9a-f]{16}[A-Z]')
ORDER BY drives DESC, last_seen DESC LIMIT 60
-- test: type=BLE ssid=S0123456789abcdefA -> S0123456789abcdefA
-- test: type=WIFI ssid=S0123456789abcdefA -> none
-- test: type=BLE ssid=S0123456789abcdef -> none
