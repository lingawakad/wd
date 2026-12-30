-- car devices by kind: phone keys, hotspots, dashcams, OBD/telematics, head units, accessories
-- replaces: car-wifi
WITH c AS (
  SELECT type, ssid, vendor, device_class, spread_km, drives, last_seen,
    CASE
      -- phone-as-key modules. Tesla: S + 16 hex chars (from the VIN) + a letter.
      -- GM_PEPS = GM passive entry (Alps Alpine module). The rest are names seen in the wild.
      WHEN type = 'BLE' AND length(ssid) = 18 AND regexp_matches(ssid, '^S[0-9a-f]{16}[A-Z]') THEN 'phone key'
      WHEN ssid ILIKE 'Rivian Phone Key%' OR ssid ILIKE 'GM_PEPS%' OR ssid ILIKE 'JLR-BLE%'
           OR ssid ILIKE 'Polestar%' OR ssid = 'EX90' THEN 'phone key'
      WHEN ssid ILIKE 'Rivian Sensor%' OR regexp_matches(ssid, '^RIVIAN[0-9]') THEN 'vehicle sensor'
      WHEN ssid ILIKE '%TPMS%' OR regexp_matches(ssid, '^PMS +[0-9A-F]') THEN 'tire pressure sensor'
      -- Bluetooth Classic device class (standard, survives renaming)
      WHEN device_class = 'Audio/video: car audio' THEN 'head unit'
      WHEN device_class = 'Audio/video: hands-free' THEN 'hands-free kit'
      -- generic Android head units and FM transmitters: CAR-BT-xxxx, CAR-xxxx-le
      WHEN regexp_matches(ssid, '^CAR2?-') OR ssid ILIKE 'BOSS AUDIO%' THEN 'head unit (generic CAR- name)'
      WHEN ssid ILIKE 'BlackVue%' OR ssid ILIKE 'VIOFO%' OR ssid ILIKE '70mai%' OR ssid ILIKE 'Thinkware%'
           OR ssid ILIKE 'Vantrue%' OR ssid ILIKE 'Nextbase%' OR ssid ILIKE 'DRV-A%'
           OR regexp_matches(ssid, '^A(119|129|139|229|329)') OR regexp_matches(ssid, '^U(1000|3000)')
           OR ssid ILIKE 'DDPAI%' OR ssid ILIKE 'SurfDash%' OR ssid ILIKE '%VANTRUE%' OR ssid ILIKE 'Dash-Cam%'
           OR ssid ILIKE 'Dashcam%' THEN 'dashcam'
      -- Dash-NNNN (mostly OUI 7C:0C:F6 Guangdong Huiwei): unbranded, seen near lots and moving with traffic
      WHEN type = 'WIFI' AND length(ssid) = 9 AND regexp_matches(ssid, '^Dash-[0-9]{4}') THEN 'probable dashcam'
      WHEN ssid ILIKE 'AutoKit%' OR ssid ILIKE 'CarPlayBox%' OR ssid ILIKE 'AAWireless%'
           OR (type <> 'WIFI' AND ssid LIKE 'AUTO-%') THEN 'CarPlay/AA adapter'
      WHEN type = 'WIFI' AND ssid LIKE 'CarPlay%' THEN 'CarPlay head unit'
      WHEN ssid ILIKE 'OBD%' OR ssid ILIKE 'FIXD%' OR ssid ILIKE 'BlueDriv%' OR ssid ILIKE 'VEEPEAK%'
           OR ssid ILIKE 'Vgate%' OR ssid ILIKE 'V-LINK%' OR ssid ILIKE 'IOS-Vlink%' OR ssid ILIKE 'CarScan%' THEN 'OBD-II dongle'
      -- usage-based-insurance plugs, fleet trackers and vehicle routers
      WHEN vendor ILIKE 'Danlaw%' OR vendor ILIKE 'SAMSARA%' OR vendor ILIKE 'CradlePoint%' OR vendor ILIKE 'CalAmp%'
           OR vendor ILIKE 'Queclink%' OR vendor ILIKE 'PeopleNet%' OR vendor ILIKE 'ACTIA%'
           OR regexp_matches(ssid, '^LMU_[0-9]') OR ssid ILIKE 'ClearSky Smart Fleet%' OR ssid ILIKE 'VL103%'
           OR regexp_matches(ssid, '^Motive[ _][A-Z0-9]{8,}') THEN 'fleet / telematics'
      WHEN ssid ILIKE 'HomeLink%' OR ssid ILIKE 'ESCORT MAX%' OR regexp_matches(ssid, '^ECHO.*Brake Control')
           OR regexp_matches(ssid, '^BLE_(Garmin Driv|dēzl|RVcam)') OR regexp_matches(ssid, '^JB4 ')
           OR ssid ILIKE 'Pedal Monster%' THEN 'car accessory'
      WHEN type = 'WIFI' AND (
           regexp_matches(ssid, '^my(Chevrolet|GMC|Buick|Cadillac)', 'i')
           OR regexp_matches(ssid, '^(CHEVROLET|BUICK|GMC|CADILLAC)[ _]?[0-9]{4}')
           OR ssid ILIKE 'Vehicle Hotspot%'
           -- radio makers that only build for cars: catches hotspots whose names were changed
           OR vendor ILIKE 'AUMOVIO%' OR vendor ILIKE 'Visteon%' OR vendor ILIKE 'ALPSALPINE%'
           OR vendor ILIKE 'Alps Alpine%' OR vendor ILIKE 'peiker%' OR vendor ILIKE 'Harman/Becker Automotive%'
           OR vendor ILIKE 'Continental Automotive%'
           OR (regexp_matches(ssid, '^Hotspot[0-9A-Za-z]{4}') AND length(ssid) = 11)
           OR (regexp_matches(ssid, '^WiFi Hotspot [0-9]{4}') AND length(ssid) = 17)
           OR regexp_matches(ssid, '^MY [A-Z]+ ?[0-9]{4}') OR regexp_matches(ssid, '^My VW')
           OR ssid ILIKE '%Tesla%' OR ssid ILIKE 'FordPass%' OR ssid ILIKE 'SYNC%' OR regexp_matches(ssid, '^Ford[ _]', 'i')
           OR ssid ILIKE 'Lincoln%' OR ssid ILIKE 'Uconnect%' OR ssid ILIKE 'Jeep%' OR ssid ILIKE 'Toyota%'
           OR ssid ILIKE 'Lexus%' OR ssid ILIKE 'HondaLink%' OR ssid ILIKE 'Honda %' OR ssid ILIKE 'Acura%'
           OR ssid ILIKE 'Hyundai%' OR ssid ILIKE 'Kia %' OR ssid ILIKE 'Genesis%' OR ssid ILIKE 'BMW%'
           OR ssid ILIKE 'MINI %' OR ssid ILIKE 'Audi%' OR regexp_matches(ssid, '^VW[ _]', 'i')
           OR ssid ILIKE 'Volkswagen%' OR ssid ILIKE 'Porsche%' OR ssid ILIKE 'Subaru%' OR ssid ILIKE 'Mercedes%'
           OR ssid ILIKE 'MB Hotspot%' OR ssid ILIKE 'Volvo%' OR ssid ILIKE 'Polestar%' OR ssid ILIKE 'Rivian%'
           OR ssid ILIKE 'Nissan%' OR ssid ILIKE 'Mazda%' OR ssid ILIKE 'Land Rover%' OR ssid ILIKE 'Jaguar%')
           THEN 'built-in hotspot'
    END AS kind
  FROM networks)
SELECT kind,
       CASE WHEN kind = 'phone key' AND length(ssid) = 18 AND ssid LIKE 'S%' THEN 'Tesla'
            WHEN ssid ILIKE 'Rivian%' OR ssid ILIKE 'RIVIAN%' THEN 'Rivian'
            WHEN ssid ILIKE 'GM_PEPS%' OR regexp_matches(ssid, '^(my)?(Chevrolet|GMC|Buick|Cadillac)', 'i') THEN 'GM'
            WHEN ssid ILIKE 'JLR%' THEN 'Jaguar Land Rover'
            WHEN ssid = 'EX90' THEN 'Volvo'
            WHEN regexp_matches(ssid, '^MY [A-Z]+ ?[0-9]{4}') THEN 'Nissan'
            WHEN regexp_matches(ssid, '^My VW') THEN 'VW'
            WHEN regexp_matches(ssid, '^Hotspot[0-9A-Za-z]{4}') THEN 'HotspotXXXX, modem by ' || coalesce(vendor, '?')
            WHEN ssid ILIKE 'Vehicle Hotspot%' THEN 'Vehicle Hotspot, modem by ' || coalesce(vendor, '?')
            WHEN kind = 'CarPlay head unit' THEN coalesce(vendor, 'CarPlay')
            WHEN regexp_matches(ssid, '^Motive[ _]') THEN 'Motive (ELD)'
            WHEN regexp_matches(ssid, '^WiFi Hotspot [0-9]') THEN 'WiFi Hotspot NNNN, modem by ' || coalesce(vendor, '?')
            WHEN ssid ILIKE 'BLE_Garmin%' OR ssid ILIKE 'BLE_dēzl%' OR ssid ILIKE 'BLE_RVcam%' THEN 'Garmin'
            WHEN ssid ILIKE 'BlackVue%' THEN 'BlackVue'
            WHEN ssid ILIKE 'DDPAI%' THEN 'DDPAI'
            WHEN ssid ILIKE 'SurfDash%' THEN 'Surfsight (fleet)'
            WHEN ssid ILIKE '%VANTRUE%' THEN 'Vantrue'
            WHEN ssid ILIKE 'Dash-Cam%' OR ssid ILIKE 'Dashcam%' THEN 'unbranded dashcam'
            WHEN kind = 'probable dashcam' THEN 'unbranded (Dash-NNNN), radio by ' || coalesce(vendor, 'local MAC')
            WHEN regexp_matches(ssid, '^A(119|129|139|229|329)') THEN 'VIOFO'
            WHEN regexp_matches(ssid, '^U(1000|3000)') THEN 'Thinkware'
            WHEN ssid ILIKE 'DRV-A%' THEN 'Kenwood'
            WHEN ssid ILIKE 'IOS-Vlink%' OR ssid ILIKE 'V-LINK%' THEN 'Vgate'
            WHEN regexp_matches(ssid, '^CAR2?-') THEN 'generic (CAR-BT...)'
            WHEN regexp_matches(ssid, '^LMU_[0-9]') THEN 'CalAmp LMU'
            WHEN ssid ILIKE 'VL103%' THEN 'VL103M tracker'
            WHEN ssid ILIKE 'HomeLink%' THEN 'HomeLink mirror'
            WHEN ssid ILIKE 'ESCORT MAX%' THEN 'Escort radar detector'
            WHEN regexp_matches(ssid, '^ECHO.*Brake Control') THEN 'ECHO trailer brake'
            WHEN regexp_matches(ssid, '^JB4 ') THEN 'JB4 tuner'
            WHEN ssid ILIKE 'Pedal Monster%' THEN 'Pedal Monster'
            WHEN kind = 'fleet / telematics' THEN coalesce(vendor, regexp_extract(ssid, '^[A-Za-z]+'))
            WHEN kind IN ('head unit', 'hands-free kit') THEN ssid
            WHEN kind = 'built-in hotspot' AND (vendor ILIKE 'AUMOVIO%' OR vendor ILIKE 'Visteon%' OR vendor ILIKE 'ALPS%'
                 OR vendor ILIKE 'peiker%' OR vendor ILIKE 'Harman%' OR vendor ILIKE 'Continental%')
                 AND NOT regexp_matches(ssid, '^(my)?(Chevrolet|GMC|Buick|Cadillac|Audi)', 'i')
                 AND NOT regexp_matches(ssid, '^MY [A-Z]+ ?[0-9]{4}')
                 THEN 'renamed, modem by ' || vendor
            ELSE coalesce(nullif(regexp_extract(ssid, '^[A-Za-z0-9]+'), ''), ssid) END AS make,
       count(*) AS devices, count(*) FILTER (WHERE drives >= 2) AS on_2plus_drives,
       max(CAST(last_seen AS DATE)) AS last_seen
FROM c WHERE kind IS NOT NULL
GROUP BY ALL ORDER BY kind, devices DESC
-- test: type=BLE ssid=S0123456789abcdefA -> phone key
-- test: type=BLE ssid=GM_PEPS_4A21 -> phone key
-- test: type=BT ssid="CAR, i" device_class="Audio/video: car audio" -> head unit
-- test: type=BLE ssid=CAR-BT-1A2B -> head unit (generic CAR- name)
-- test: ssid=VIOFO_A139_1A2B -> dashcam
-- test: ssid=N4PRO_VANTRUE_c5a8 -> dashcam
-- test: ssid=Dash-9311 vendor="Guangdong Huiwei High-tech Co., Ltd." -> probable dashcam
-- test: ssid=Dash-12345 -> none
-- test: type=BLE ssid=OBDII -> OBD-II dongle
-- test: ssid=x vendor="SAMSARA NETWORKS INC" -> fleet / telematics
-- test: ssid=Hotspot47FA vendor="AUMOVIO Systems, Inc." -> built-in hotspot
-- test: ssid=myChevrolet -> built-in hotspot
-- test: ssid="WiFi Hotspot 1234" -> built-in hotspot
-- test: ssid=Hotspot12345 -> none
-- test: ssid=MyHomeWiFi -> none
