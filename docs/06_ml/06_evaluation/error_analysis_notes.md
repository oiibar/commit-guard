## Example cases

Read by hand, seed 54. B3-M threshold 0.169.

- Alerts 6360 and 6435 (phpMyAdmin) have the same rule, file and commit, and both scored 0.175. Alert 6360 is on a line the fix deleted (TP) and 6435 is not (FP). File-level features cannot separate them, so any threshold keeps both or hides both.
- Alert 19120 (phpMyAdmin) is a real alert in a file of 2,158 lines. B3-M scored it 0.121 and hid it in all five seeds. The model has learned that alerts in large files are rarely TP.
- Alert 21214 (MerlinsBoard) is a false alarm in a file of 66 lines, unrelated to the fix. B3-M scored it 0.834. In small files a fix changes a large share of the lines, so the model rates alerts there as likely TP.

## Future work

- Add features of the alert's own line and data flow that do not use the fix.
- Calibrate the B3-M scores, for example with isotonic regression fitted on val.
- Average scores over several seeds to reduce the spread in FPR.
- Hand-check the labels of a test subset to measure label noise.
