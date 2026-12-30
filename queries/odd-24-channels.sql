-- makers whose 2.4 GHz APs sit off channels 1/6/11
SELECT coalesce(vendor, '(unknown)') AS vendor, count(*) AS aps,
       count(*) FILTER (WHERE channel NOT IN (1, 6, 11)) AS off_1_6_11,
       round(100.0 * count(*) FILTER (WHERE channel NOT IN (1, 6, 11)) / count(*), 1) AS pct_off
FROM networks WHERE type = 'WIFI' AND band = '2.4 GHz' AND channel BETWEEN 1 AND 14
GROUP BY 1 HAVING aps >= 10 ORDER BY pct_off DESC
-- test: vendor=Acme band="5 GHz" channel=36 -> none
