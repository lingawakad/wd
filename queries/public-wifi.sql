-- chain, hotel, apartment and campus Wi-Fi (mappable)
WITH p AS (
  SELECT type, mac, ssid, vendor, security, last_seen,
    CASE
      WHEN ssid ILIKE 'Walmart%' OR ssid = 'SaveMoney' THEN 'Walmart'
      WHEN ssid ILIKE 'McDonalds%' OR ssid LIKE 'McD-%' THEN 'McDonald''s'
      WHEN ssid LIKE 'CFA %' THEN 'Chick-fil-A'
      WHEN ssid LIKE 'CK_%' AND vendor ILIKE 'Mist%' THEN 'Circle K'
      WHEN ssid ILIKE 'Starbucks%' OR ssid ILIKE 'Google Starbucks%' THEN 'Starbucks'
      WHEN ssid ILIKE 'Target%Guest%' THEN 'Target'
      WHEN ssid = 'attwifi' THEN 'AT&T Wi-Fi hotspot'
      WHEN ssid = 'xfinitywifi' THEN 'Xfinity hotspot'
      WHEN regexp_matches(ssid, '^Spectrum (Free|Mobile|WiFi)', 'i') THEN 'Spectrum hotspot'
      WHEN ssid ILIKE 'Marriott%' THEN 'Marriott'
      WHEN ssid ILIKE 'QualityInn%' OR ssid ILIKE 'Quality Inn%' THEN 'Quality Inn'
      WHEN ssid ILIKE 'Sonesta%' THEN 'Sonesta'
      WHEN regexp_matches(ssid, '^Motel ?6', 'i') THEN 'Motel 6'
      WHEN ssid ILIKE 'Hampton%' OR ssid ILIKE 'Hilton%' THEN 'Hilton'
      WHEN ssid ILIKE 'Holiday Inn%' OR ssid ILIKE 'IHG%' THEN 'IHG'
      WHEN ssid ILIKE 'WhiteSky%' THEN 'WhiteSky (apartments)'
      WHEN ssid = 'eduroam' THEN 'eduroam (campus)'
    END AS operator
  FROM networks WHERE type = 'WIFI' AND ssid IS NOT NULL)
SELECT CASE WHEN operator IN ('Walmart', 'Target') THEN 'retail'
            WHEN operator IN ('McDonald''s', 'Chick-fil-A', 'Circle K', 'Starbucks') THEN 'food and fuel'
            WHEN operator IN ('Marriott', 'Quality Inn', 'Sonesta', 'Motel 6', 'Hilton', 'IHG') THEN 'hotel'
            WHEN operator LIKE '%hotspot%' THEN 'provider hotspot'
            WHEN operator LIKE 'WhiteSky%' THEN 'apartments'
            ELSE 'campus' END AS kind,
       operator, ssid AS name, type, mac, coalesce(vendor, '') AS vendor, security, CAST(last_seen AS DATE) AS last_seen
FROM p WHERE operator IS NOT NULL
ORDER BY kind, operator, last_seen DESC NULLS LAST
-- test: ssid=xfinitywifi -> Xfinity hotspot
-- test: ssid=attwifi -> AT&T Wi-Fi hotspot
-- test: ssid="CFA Guest" -> Chick-fil-A
-- test: ssid="McDonalds Free WiFi" -> McDonald's
-- test: ssid=SpectrumSetup-A1 -> none
