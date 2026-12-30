-- Wi-Fi that travelled 1.5+ km within one drive: cars, phone hotspots, buses (mappable)
WITH t AS (  -- each Wi-Fi network's extent on each drive (middle 90% of fixes, so a GPS jump doesn't count)
  SELECT mac, coalesce(session, strftime(seen_at, '%Y-%m-%d')) AS drive,
         quantile_cont(lat, 0.05) AS la0, quantile_cont(lat, 0.95) AS la1,
         quantile_cont(lon, 0.05) AS lo0, quantile_cont(lon, 0.95) AS lo1
  FROM sightings
  WHERE type = 'WIFI' AND lat IS NOT NULL AND lon IS NOT NULL AND NOT (lat = 0 AND lon = 0)
  GROUP BY ALL HAVING count(*) >= 3),
m AS (SELECT mac, round(max(2 * 6371 * asin(sqrt(pow(sin(radians(la1 - la0) / 2), 2) + cos(radians(la0)) * cos(radians(la1)) * pow(sin(radians(lo1 - lo0) / 2), 2)))), 2) AS travel_km FROM t GROUP BY mac)
SELECT CASE
         WHEN n.mac IN (SELECT mac FROM @car-devices-list) THEN 'car'
         WHEN n.vendor ILIKE 'CradlePoint%' OR n.vendor ILIKE 'Sierra Wireless%' OR n.vendor ILIKE 'Inseego%'
              OR n.vendor ILIKE 'SAMSARA%' OR n.vendor ILIKE 'Peplink%' OR n.vendor ILIKE 'PeopleNet%'
              OR n.vendor ILIKE 'ACTIA%' OR n.vendor ILIKE 'AirLink%' OR n.vendor ILIKE 'Calamp%'
              OR regexp_matches(n.ssid, '(bus|transit|coach|amtrak|shuttle)', 'i')
              THEN 'bus / transit / fleet'
         WHEN n.locally_administered OR n.ssid LIKE '%''s %'
              OR regexp_matches(n.ssid, '(iPhone|Galaxy|Pixel|AndroidAP|OnePlus|moto|Hotspot)', 'i') THEN 'phone hotspot'
         ELSE 'other moving' END AS kind,
       n.ssid AS name, n.type, n.mac, coalesce(n.vendor, '') AS vendor, m.travel_km,
       n.drives, n.spread_km, CAST(n.last_seen AS DATE) AS last_seen
FROM m JOIN networks n ON n.type = 'WIFI' AND n.mac = m.mac
WHERE m.travel_km >= 1.5
ORDER BY m.travel_km DESC
