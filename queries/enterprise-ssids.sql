-- 802.1X networks: offices, schools, eduroam
SELECT ssid, count(*) AS bssids, count(DISTINCT vendor) AS makers, round(max(spread_km), 1) AS spread_km,
       round(avg(est_lat), 4) AS lat, round(avg(est_lon), 4) AS lon
FROM networks
WHERE type = 'WIFI' AND ssid IS NOT NULL
  AND (security = 'Enterprise' OR ssid = 'eduroam')   -- some scanners report eduroam as plain WPA2
GROUP BY ssid ORDER BY bssids DESC LIMIT 40
-- test: ssid=CorpNet security=Enterprise -> CorpNet
-- test: ssid=eduroam security=WPA2-Personal -> eduroam
-- test: ssid=HomeNet security=WPA2-Personal -> none
