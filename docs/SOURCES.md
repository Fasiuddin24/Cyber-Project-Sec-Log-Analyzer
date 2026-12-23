# Literature sources

## 1. Kent and Souppaya (2006), NIST SP 800-92, Guide to Computer Security Log Management
Link: https://csrc.nist.gov/projects/log-management/publications
Accessed: 24 December 2026
What it says: Guidance on why organisations need to manage security logs and how to handle them, including storage and analysis. A Rev. 1 is available only as a draft.
How our project uses it: It gives the background for our pipeline: parsing log records, analysing them and storing the results.

## 2. MITRE ATT&CK, T1110 Brute Force
Link: https://attack.mitre.org/techniques/T1110/
Accessed: 24 December 2026
What it says: Describes how attackers try to get into accounts by guessing or cracking passwords.
How our project uses it: It motivates rule R1 (repeated failed logins by user or IP) and rule R2 (successful login after several failures).

## 3. OWASP Cheat Sheet Series, Logging Cheat Sheet
Link: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
Accessed: 24 December 2026
What it says: Advice for developers on logging security events, such as login successes and failures and access control failures.
How our project uses it: It supports our choice of event types, including failed logins, successful logins and denied access.

## 4. He, Zhu, He and Lyu (2016), Experience Report: System Log Analysis for Anomaly Detection, ISSRE, pp. 207-218
Link: https://doi.org/10.1109/ISSRE.2016.21
Accessed: 24 December 2026
What it says: Reviews and compares automated methods for finding anomalies in system logs, as manual inspection does not scale.
How our project uses it: It gives a contrast with our approach. We use fixed, explainable rules instead of learned models.

## 5. Axelsson (2000), The Base-Rate Fallacy and the Difficulty of Intrusion Detection, ACM TISSEC 3(3), pp. 186-205
Link: https://doi.org/10.1145/357830.357849
Accessed: 24 December 2026
What it says: When real intrusions are rare, even a low false alarm rate can mean that many alerts are false.
How our project uses it: It helps us discuss the B07 false positive, and why results on a small synthetic dataset do not show real-world accuracy.
