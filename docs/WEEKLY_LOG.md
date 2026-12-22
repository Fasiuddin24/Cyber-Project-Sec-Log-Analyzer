# Weekly log (required by the brief, Section 20)


| Date    | Member   | Tasks completed                                     | Decisions made                                    | Blockers | Commits / reviewed by |
|-------- |----------|-----------------                                    |----------------                                   |----------|-----------------------|
|23/12/26 |Fasiuddin |Created the GitHub repository, cloned it, copied the   Worked on a single main branch
                     project files in, set up a Python virtual environment  Python standard library only; synthetic data only
                     , and ran the full test suite (48 passed). Added the 
                     README team section                                  |                                                   |          |                       |
|23/12/26 |Fasiuddin |Read and committed the data models, rule configuration  Rules are configured through `config/rules.json` 
									     so thresholds can be changed without editing code
                     loader and CSV parser. Ran the 8 parser tests. Studied
                     how malformed rows are rejected and how fatal and non-                                                   
                     fatal errors differ.                                 |                                                   |          |                   |
|23/12/26 |Fasiuddin |Committed the synthetic dataset generator, data dict    Labels kept in a separate file; B07 (false positive)
                                                                             and M08 (false negative included deliberately for 
                                                                             honest error analysis; window is inclusive and 
                                                                             threshold is `>=` 
                     ionary and sample data. Verified 196 valid events, 0 
                     rejected; and 2 valid, 6 rejected, 1 blank in the 
                     malformed file. Committed the five detection rules, 
                     the engine and the rule tests (26 passed). Verified 
                     11 alerts on the sample dat
                     a.                                                   |                                                   |          |                       |
|23/12/26 |Fasiuddin |Committed SQLite/JSON/CSV storage, pseudonymization,    Unit of analysis is the (scenario, rule) pair;
									     undefined metrics are shown as "undefined", not 0
                     and the evaluation module. Verified overall TP 9,FP 1
                     , TN 69, FN 1 (precision, recall and F1 all 0.900). 
                     Committed the CLI and integration tests (48 passed in
                     total).                                              |                                                    |          |>
|23/12/26 |Fasiuddin |Ran the analysis, evaluation and benchmark on my own    Benchmark timings are reported from my own 
 									     machine together with the environment details
                     machine and saved the results. Added the GitHub Actions
                     workflow and the team documents. Took screenshots as 
                     evidence.                                            |                                                    |          |>
|         |          |                                                     |                   			 	       |          |>
|         |          |                                                     |                				       |          |>
|         |          |                                                     |                                                    |          |
|         |          |                                                     |                                                    |          |>
|         |          |                                                     |                                                    |          |>
|         |          |                                                     |                                                    |          |>


