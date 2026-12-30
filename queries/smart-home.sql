-- smart-home devices by kind and brand: lights, garage, climate, appliances, cameras... (mappable)
-- replaces: setup-mode-iot
WITH h AS (
  SELECT type, mac, ssid, vendor, drives, last_seen,
    CASE
      WHEN type = 'WIFI' AND (ssid ILIKE 'ESP_%' OR ssid ILIKE 'ESP-%' OR ssid ILIKE 'Tasmota%' OR ssid ILIKE 'shelly%'
           OR ssid ILIKE 'Amazon-%' OR ssid ILIKE 'Ring Setup%' OR ssid ILIKE 'Wyze%' OR ssid ILIKE 'HP-Setup%'
           OR ssid ILIKE 'SmartLife%' OR ssid ILIKE 'Tuya%' OR ssid ILIKE 'WiZ_%' OR ssid ILIKE 'Govee%'
           OR ssid ILIKE 'Sonos%' OR right(ssid, 3) = '_AP' OR ssid ILIKE 'Chromecast%'
           OR (ssid ILIKE '%setup%' AND NOT regexp_matches(ssid, '^(SpectrumSetup|XFSETUP)', 'i'))
           OR ssid ILIKE 'Kasa%' OR ssid ILIKE 'TP-LINK_Smart%') THEN 'setup mode'
      WHEN regexp_matches(ssid, '^(Govee_|ihoment_|GBK_|GVH[0-9A-F]|GV5[0-9])') THEN 'Govee'
      WHEN regexp_matches(ssid, '^(ELK-BLED|LEDnetWF|LEDBLE-|LED_BLE_|LEDDMX-|Triones|BLEDIM|MELK-|SP[0-9]{3}E|Hello Fairy|iledcolor|SpotLED|CoolLED|YX_LED)')
           THEN 'generic LED controller'
      WHEN ssid ILIKE 'C-by-GE%' OR ssid = 'telink_mesh1' OR vendor ILIKE 'GE Lighting%' THEN 'Cync (GE)'
      WHEN ssid ILIKE 'Nanoleaf%' THEN 'Nanoleaf'
      WHEN ssid ILIKE 'Hue %' THEN 'Philips Hue'
      WHEN ssid ILIKE 'Feit%' THEN 'Feit'
      WHEN ssid ILIKE '%WiZ%' THEN 'WiZ'
      WHEN ssid LIKE 'MyQ-%' THEN 'Chamberlain MyQ'
      WHEN ssid LIKE 'DREO%' OR ssid ILIKE 'Dreo %' THEN 'Dreo'
      WHEN regexp_matches(ssid, '^(Core[0-9]{3}S|LAP-[A-Z][0-9]{3}S)', 'i') THEN 'Levoit'
      WHEN ssid ILIKE 'midea%' OR vendor ILIKE '%Midea%' THEN 'Midea'
      WHEN ssid LIKE 'GR-AC%' THEN 'Gree'
      WHEN ssid ILIKE 'Smart Thermostat%' THEN 'thermostat'
      WHEN vendor ILIKE 'SJI%' OR vendor ILIKE 'Seongji%' OR vendor ILIKE 'Wisol%' OR ssid LIKE '[Refrigerator]%'
           OR regexp_matches(ssid, '^(Washer|Dryer|Fridge|Dishwasher|Refrigerato|Samsung Range|Samsung[(])')
           THEN 'Samsung appliance'
      WHEN ssid LIKE 'Rinnai%' THEN 'Rinnai water heater'
      WHEN ssid LIKE 'Vertuo%' THEN 'Nespresso'
      WHEN ssid ILIKE 'Fellow %' OR ssid ILIKE 'Ember %' OR ssid ILIKE 'Masterbuilt%' OR ssid ILIKE 'Tovala%'
           OR ssid ILIKE 'XBLOOM%' THEN 'kitchen gadget'
      WHEN ssid LIKE 'bhyve%' THEN 'Orbit b-hyve'
      WHEN ssid ILIKE 'Wyze Lock%' OR ssid LIKE 'SCHLAGE%' THEN 'smart lock'
      WHEN regexp_matches(ssid, '^Ring [0-9a-fA-F]{2}') THEN 'Ring'
      WHEN ssid ILIKE 'Nest Cam%' THEN 'Nest Cam'
      WHEN ssid ILIKE 'wyze%' THEN 'Wyze'
      WHEN ssid ILIKE 'Kuna%' THEN 'Kuna'
      WHEN ssid ILIKE 'Furbo%' THEN 'Furbo'
      WHEN ssid ILIKE 'Echo %' THEN 'Amazon Echo'
      -- Nest setup names: every one that came with a Google/Nest maker ID was N0 + 3 characters
      WHEN length(ssid) = 5 AND regexp_matches(ssid, '^N0[0-9A-Z]{3}') THEN 'Google Nest (likely)'
      WHEN ssid LIKE 'Envoy%' THEN 'Enphase solar'
      WHEN ssid LIKE 'SmartSolar%' OR ssid LIKE 'SmartBatterySense%' OR ssid LIKE 'Cerbo GX%' THEN 'Victron'
      WHEN ssid LIKE 'SOLIX%' THEN 'Anker SOLIX'
      WHEN ssid LIKE 'Whisker%' THEN 'Ting (Whisker Labs)'
      WHEN ssid LIKE 'ResMed %' OR ssid LIKE 'PR BT %' THEN 'CPAP (ResMed / Philips)'
      WHEN ssid LIKE 'Luba-%' OR ssid LIKE 'MOWER%' OR ssid LIKE 'NARWAL%' OR vendor ILIKE 'iRobot%' THEN 'robot vacuum / mower'
      WHEN ssid IN ('TY', 'TUYA_') OR vendor ILIKE 'Tuya%' THEN 'Tuya'
      WHEN ssid ILIKE 'Pura-%' THEN 'Pura'
      WHEN ssid LIKE 'ARLO%' OR vendor ILIKE 'Arlo%' THEN 'Arlo'
      WHEN vendor ILIKE 'SkyBell%' THEN 'SkyBell'
      WHEN vendor ILIKE 'Vivint%' THEN 'Vivint'
      WHEN vendor ILIKE 'Ring LLC%' THEN 'Ring'
    END AS brand
  FROM networks WHERE ssid IS NOT NULL)
SELECT CASE
         WHEN brand = 'setup mode' THEN 'Wi-Fi setup mode'
         WHEN brand IN ('Govee', 'generic LED controller', 'Cync (GE)', 'Nanoleaf', 'Philips Hue', 'Feit', 'WiZ')
              THEN 'lighting and sensors'
         WHEN brand = 'Chamberlain MyQ' THEN 'garage door'
         WHEN brand IN ('Dreo', 'Levoit', 'Midea', 'Gree', 'thermostat') THEN 'climate and air'
         WHEN brand IN ('Samsung appliance', 'Rinnai water heater', 'Nespresso', 'kitchen gadget') THEN 'appliance'
         WHEN brand = 'Orbit b-hyve' THEN 'irrigation'
         WHEN brand IN ('Ring', 'Nest Cam', 'Wyze', 'Kuna', 'Furbo', 'Arlo', 'SkyBell') THEN 'camera or doorbell'
         WHEN brand = 'Vivint' THEN 'security system'
         WHEN brand = 'smart lock' THEN 'lock'
         WHEN brand IN ('Amazon Echo', 'Google Nest (likely)') THEN 'assistant or hub'
         WHEN brand IN ('Enphase solar', 'Victron', 'Anker SOLIX', 'Ting (Whisker Labs)') THEN 'energy'
         WHEN brand LIKE 'CPAP%' THEN 'medical'
         WHEN brand LIKE 'robot%' THEN 'robot'
         ELSE 'other smart home' END AS kind,
       brand, ssid AS name, type, mac, coalesce(vendor, '') AS vendor, drives, CAST(last_seen AS DATE) AS last_seen
FROM h WHERE brand IS NOT NULL
ORDER BY kind, brand, last_seen DESC NULLS LAST
-- test: ssid=ESP_1A2B3C -> setup mode
-- test: ssid="Ring Setup 4A" -> setup mode
-- test: ssid=SpectrumSetup-A1 -> none
-- test: ssid=XFSETUP-1A2B -> none
-- test: type=BLE ssid=Govee_H6159_1A2B -> Govee
-- test: type=BLE ssid="Hue Lamp" -> Philips Hue
-- test: type=BLE ssid=N0ABC -> Google Nest (likely)
-- test: type=BLE ssid=N0ABCD -> none
