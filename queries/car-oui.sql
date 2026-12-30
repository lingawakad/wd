-- devices by maker: automakers, factory suppliers, aftermarket stereos, dashcams, telematics
WITH c AS (
  SELECT type, mac, ssid, vendor, spread_km, last_seen,
    CASE
      WHEN vendor ILIKE 'Tesla%' OR vendor ILIKE 'Ford Motor%' OR vendor ILIKE 'Volkswagen Group%'
           OR vendor ILIKE 'BMW AG%' OR vendor ILIKE 'Mercedes-Benz%' OR vendor ILIKE 'Daimler%'
           OR vendor ILIKE '%Porsche%' OR vendor ILIKE 'Lucid Motors%' OR vendor ILIKE 'NIO Co%'
           OR vendor ILIKE 'Woven By Toyota%' OR vendor ILIKE 'Toyota Technical%' OR vendor ILIKE 'Rivian%'
           OR vendor ILIKE 'General Motors%' OR vendor ILIKE 'Hyundai Motor%' THEN 'automaker'
      WHEN vendor ILIKE 'Pioneer%' OR vendor ILIKE '%KENWOOD%' OR vendor ILIKE 'Clarion%'
           OR vendor ILIKE 'Alps Alpine%' OR vendor ILIKE 'Alpine Electronics%' THEN 'aftermarket stereo brand'
      WHEN vendor ILIKE 'Harman/Becker Automotive%' OR vendor ILIKE 'Continental Automotive%'
           OR vendor ILIKE 'AUMOVIO%' OR vendor ILIKE 'Bosch Car Multimedia%' OR vendor ILIKE '%Visteon%' OR vendor ILIKE 'DENSO Co%'
           OR vendor ILIKE 'APTIV%' OR vendor ILIKE 'Panasonic Automotive%' OR vendor ILIKE 'Valeo%'
           OR vendor ILIKE '%Marelli%' OR vendor ILIKE 'Ficosa%' OR vendor ILIKE 'Lear Corporation%'
           OR vendor ILIKE 'peiker%' THEN 'factory supplier'
      WHEN vendor ILIKE '70mai%' OR vendor ILIKE 'Pittasoft%' OR vendor ILIKE 'Thinkware%' THEN 'dashcam maker'
      WHEN vendor ILIKE 'Danlaw%' OR vendor ILIKE 'SAMSARA%' OR vendor ILIKE 'CradlePoint%' OR vendor ILIKE 'CalAmp%'
           OR vendor ILIKE 'Queclink%' OR vendor ILIKE 'Teltonika%' OR vendor ILIKE 'UAB%Teltonika%' THEN 'telematics maker'
    END AS kind
  FROM networks WHERE vendor IS NOT NULL)
SELECT kind, vendor, count(*) FILTER (WHERE type = 'WIFI') AS wifi, count(*) FILTER (WHERE type = 'BLE') AS ble,
       count(*) FILTER (WHERE type = 'BT') AS bt_classic, round(avg(spread_km), 1) AS avg_spread_km,
       max(CAST(last_seen AS DATE)) AS last_seen,
       string_agg(DISTINCT ssid, ', ') FILTER (WHERE ssid IS NOT NULL) AS example_names
FROM c WHERE kind IS NOT NULL
GROUP BY ALL ORDER BY kind, wifi + ble + bt_classic DESC
-- test: vendor="Tesla, Inc." -> automaker
-- test: vendor="Panasonic Automotive Systems Co.,Ltd" -> factory supplier
-- test: vendor="Pioneer Corporation" -> aftermarket stereo brand
-- test: vendor="NETGEAR" -> none
