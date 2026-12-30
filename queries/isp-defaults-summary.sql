-- the same, counted, with each provider's share of all Wi-Fi
SELECT kind, provider, count(*) AS networks,
       round(100.0 * count(*) / (SELECT count(*) FROM networks WHERE type = 'WIFI'), 2) AS pct_of_all_wifi,
       mode(vendor) AS usual_hardware
FROM @isp-defaults GROUP BY ALL ORDER BY networks DESC
-- test: ssid=SpectrumSetup-A1 -> Spectrum
-- test: ssid=MyNetwork -> none
