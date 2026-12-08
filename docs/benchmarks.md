# Benchmarks

`python bench/run.py` streams 50 copies of the synthetic example day (1,007 events each, shifted a day apart) through one `Hunt` with the PSA address list loaded, one event at a time.

| Machine | Python | Events | Events per second | Findings |
| --- | --- | --- | --- | --- |
| 8 vCPU Linux VM | 3.13 | 50,350 | about 34,000 | 1,000 (20 per day, as for one day) |

Most of the time goes to the per-source windows on HTTP events and the bounded edit distance on failed requests. The distance is capped at 512 characters per request line and stops once the bound is passed, so a long hostile URL costs no more than a short one. State is trimmed per window and swept every 50,000 events or hour of log time. On this stream the per-key state stays at about 200 entries from day 5 to day 50 (`Hunt.state_size()`); what grows is the findings list itself, about 25 KiB per day of findings with evidence.
