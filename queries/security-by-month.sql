-- WPA3, weak security and 6 GHz share by month first seen
SELECT strftime(first_seen, '%Y-%m') AS month, count(*) AS new_wifi,
       round(100.0 * count(*) FILTER (WHERE security IN ('WPA3-Personal', 'WPA2/WPA3 transition')) / count(*), 1) AS pct_wpa3,
       round(100.0 * count(*) FILTER (WHERE security IN ('Open', 'WEP', 'WPA (legacy)')) / count(*), 1) AS pct_weak,
       round(100.0 * count(*) FILTER (WHERE band = '6 GHz') / count(*), 1) AS pct_6ghz
FROM networks WHERE type = 'WIFI' AND first_seen IS NOT NULL
GROUP BY 1 ORDER BY 1
-- test: security=WPA3-Personal first_seen="2026-11-05 10:00:00" -> 2026-11
-- test: type=BLE first_seen="2026-11-05 10:00:00" -> none
