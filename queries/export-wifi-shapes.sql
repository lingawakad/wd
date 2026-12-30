-- write wd-wifi-shapes.csv: Wi-Fi name patterns (letters/digits masked), no MACs or locations
COPY (
  WITH w AS (SELECT ssid, vendor, security, regexp_extract(ssid, '^[A-Za-z]+') AS word
             FROM networks WHERE type = 'WIFI' AND ssid IS NOT NULL),
  common AS (SELECT word FROM w WHERE length(word) >= 2 GROUP BY word HAVING count(*) >= 10),
  shaped AS (
    SELECT coalesce(c.word, '') || regexp_replace(regexp_replace(regexp_replace(
             substr(w.ssid, length(coalesce(c.word, '')) + 1), '[a-z]', 'a', 'g'), '[A-Z]', 'A', 'g'), '[0-9]', '9', 'g') AS shape,
           w.vendor, w.security
    FROM w LEFT JOIN common c ON c.word = w.word)
  SELECT shape, count(*) AS networks, mode(vendor) AS top_vendor, mode(security) AS top_security
  FROM shaped GROUP BY shape HAVING count(*) >= 3 ORDER BY networks DESC
) TO 'wd-wifi-shapes.csv' (HEADER)
