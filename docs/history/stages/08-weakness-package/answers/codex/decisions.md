# Stage 08 decisions

- Restored the absent scoring labels from the checked-in golden expectations and strict score tests. They are test data in this working copy; the external labelled corpus was not edited.
- Kept the parser's actual YAML source locations and fixed the tests' incorrect expectations. Reporting the key's own line is more precise for unknown keys and empty patterns.
- A canceled HTTP request can stop before the test server receives it. The notice test now compares the request count before and after the second run, which checks the promised no-retry behavior without assuming network timing.
