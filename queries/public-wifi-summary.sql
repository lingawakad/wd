-- the same, counted, with how many are open
SELECT kind, operator, count(*) AS access_points, count(DISTINCT name) AS names,
       count(*) FILTER (WHERE security = 'Open') AS open
FROM @public-wifi GROUP BY ALL ORDER BY access_points DESC
-- test: ssid=attwifi -> AT&T
-- test: ssid=MyNetwork -> none
