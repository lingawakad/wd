-- the same, counted
SELECT kind, brand, count(*) AS devices FROM @printers-tvs GROUP BY ALL ORDER BY devices DESC
-- test: ssid="DIRECT-1A-HP OfficeJet 8020" -> HP printer
