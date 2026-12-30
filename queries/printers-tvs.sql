-- printers, TVs and soundbars, over Wi-Fi Direct and Bluetooth (mappable)
-- replaces: wifi-direct
WITH p AS (
  SELECT type, mac, ssid, vendor, drives, last_seen,
    CASE
      WHEN ssid ILIKE 'DIRECT-%HP%' OR (ssid ILIKE 'HP %' AND regexp_matches(ssid, '(Jet|Laser|ENVY|Tank)', 'i')) THEN 'HP printer'
      WHEN ssid ILIKE 'DIRECT-%Brother%' OR ssid ILIKE 'DIRECT-%BRN%' THEN 'Brother printer'
      WHEN regexp_matches(ssid, '^(RJ|PJ|QL|TD)-[0-9]{3,4}') THEN 'Brother mobile printer'
      WHEN ssid ILIKE 'DIRECT-%EPSON%' OR regexp_matches(ssid, '^(DIRECT-.*)?(ET|WF|XP|EW)-[0-9]{4}') THEN 'Epson printer'
      WHEN ssid ILIKE 'DIRECT-%Canon%' OR vendor ILIKE 'CANON%' THEN 'Canon printer'
      WHEN vendor ILIKE 'Zebra%' THEN 'Zebra label printer'
      WHEN ssid LIKE '[TV]%' OR ssid ILIKE 'DIRECT-%[TV]%' OR ssid ILIKE '%Crystal UHD%' OR ssid ILIKE '%QLED%'
           OR ssid ILIKE '%Business TV%' OR ssid ILIKE '%The Frame%' OR ssid ILIKE '%Smart Monitor%'
           OR regexp_matches(ssid, '^[0-9]{2}.{1,2} FHD') OR regexp_matches(ssid, '^Samsung .*TV') THEN 'Samsung TV'
      WHEN ssid ILIKE '[AV] Samsung%' THEN 'Samsung soundbar'
      WHEN ssid ILIKE '[LG]%' OR ssid ILIKE 'DIRECT-%LG%' THEN 'LG TV'
      WHEN regexp_matches(ssid, '^LG [A-Z]{1,3}[0-9]') AND (vendor ILIKE 'MCS Logic%' OR vendor ILIKE 'GSD%'
           OR vendor ILIKE 'Texas Instruments%' OR ssid LIKE '%(%') THEN 'LG soundbar'
      WHEN ssid ILIKE 'Hisense%' THEN 'Hisense TV'
      WHEN ssid ILIKE 'tcl%' THEN 'TCL TV or soundbar'
      WHEN ssid ILIKE 'VIZIO%' THEN 'Vizio'
      WHEN ssid ILIKE '%Roku%' THEN 'Roku'
      WHEN ssid ILIKE 'DIRECT-%Bravia%' OR ssid ILIKE 'DIRECT-%Sony%' THEN 'Sony TV'
      WHEN ssid ILIKE 'YamahaAV%' OR ssid ILIKE 'Yamaha %' THEN 'Yamaha AV'
      WHEN ssid ILIKE 'DIRECT-%' THEN 'other Wi-Fi Direct'
    END AS brand
  FROM networks WHERE ssid IS NOT NULL)
SELECT CASE WHEN brand LIKE '%printer%' THEN 'printer' WHEN brand = 'other Wi-Fi Direct' THEN 'other Wi-Fi Direct'
            ELSE 'TV or AV' END AS kind,
       brand, ssid AS name, type, mac, coalesce(vendor, '') AS vendor, drives, CAST(last_seen AS DATE) AS last_seen
FROM p WHERE brand IS NOT NULL
ORDER BY kind, brand, last_seen DESC NULLS LAST
-- test: ssid="DIRECT-1A-HP OfficeJet 8020" -> HP printer
-- test: ssid="[TV] Samsung Q60 Series" -> Samsung TV
-- test: ssid=DIRECT-xyBRN008077 -> Brother printer
-- test: ssid=MyNetwork -> none
