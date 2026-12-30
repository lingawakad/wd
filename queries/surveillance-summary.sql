-- the same, counted by category and how it matched
SELECT category, matched_by, count(*) AS devices, count(*) FILTER (WHERE drives >= 2) AS on_2plus_drives,
       max(last_seen) AS last_seen
FROM @surveillance GROUP BY ALL ORDER BY devices DESC
-- test: ssid=Flock-1A2B3C -> Flock
-- test: ssid=MyNetwork -> none
