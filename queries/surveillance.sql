-- ALPR, cameras, body cams, drones, gunshot sensors, with why each matched (mappable)
WITH s AS (
  SELECT type, mac, ssid, vendor, bt_company, drives, best_rssi, est_lat, est_lon, last_seen, camera_m,
    list_has_any(tag_categories, ['ALPR', 'Automated License Plate Reader (ALPR) / Security Camera',
                                  'Body Camera / Law Enforcement', 'Gunshot detection',
                                  'Security Cameras', 'Drones']) AS tagged,
    CASE  -- makers, by registered name (Axon is registered under its old name, Taser International)
      WHEN vendor ILIKE 'Taser%' OR vendor ILIKE 'Axon Enterprise%' THEN 'Axon (Taser) police equipment'
      WHEN vendor ILIKE 'WatchGuard Video%' OR vendor ILIKE 'Utility, Inc%' OR vendor ILIKE 'Digital Ally%'
           THEN 'Police body / in-car video'
      WHEN vendor ILIKE 'i-PRO%' THEN 'i-PRO (body cams and security cameras)'
      WHEN vendor ILIKE 'ShotSpotter%' OR vendor ILIKE 'SoundThinking%' THEN 'Gunshot detection'
    END AS by_maker,
    CASE  -- names: body-cam models, and the Flock names public detectors use
      WHEN regexp_matches(ssid, '^(BWL7-|BWC[0-9]{4}_)') THEN 'Police body / in-car video'
      WHEN ssid ILIKE 'Flock%' OR ssid ILIKE 'FS Ext Battery%' THEN 'Flock (by name)'
      WHEN ssid ILIKE 'Penguin%' OR ssid ILIKE 'Pigvision%' THEN 'possible Flock (Penguin / Pigvision name)'
    END AS by_name,
    tag_categories
  FROM networks)
SELECT coalesce(CASE WHEN tagged THEN array_to_string(tag_categories, ', ') END, by_maker, by_name) AS category,
       CASE WHEN tagged THEN 'signature' WHEN by_maker IS NOT NULL THEN 'maker' ELSE 'name' END AS matched_by,
       type, coalesce(ssid, '') AS name, mac, coalesce(vendor, bt_company, '') AS maker, drives, best_rssi,
       round(est_lat, 5) AS lat, round(est_lon, 5) AS lon, CAST(last_seen AS DATE) AS last_seen,
       round(camera_m) AS known_camera_m   -- nearest DeFlock/OSM camera (wd.py cameras); empty: none within 1 km
FROM s WHERE tagged OR by_maker IS NOT NULL OR by_name IS NOT NULL
ORDER BY category, last_seen DESC NULLS LAST
-- test: ssid=Flock-1A2B3C -> Flock (by name)
-- test: ssid=Penguin-1234 -> possible Flock
-- test: vendor="Taser International Inc." -> Axon (Taser)
-- test: tags=flock tag_categories=ALPR -> ALPR
-- test: ssid=MyNetwork vendor=NETGEAR -> none
