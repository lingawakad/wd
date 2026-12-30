-- the same, counted
SELECT kind, brand, count(*) AS devices, count(*) FILTER (WHERE drives >= 2) AS on_2plus_drives
FROM @smart-home GROUP BY ALL ORDER BY devices DESC
-- test: type=BLE ssid=Govee_H6159_1A2B -> Govee
-- test: ssid=MyNetwork -> none
