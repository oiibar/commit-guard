# Frontend user flows

Source: Figma prototype (docs/05_prototype/designs) and backend contract
(`POST /analyze`, see src/backend/README.md).

## Flow 1. Analyze a commit (main path)

```mermaid
flowchart LR
    A[Open GitHub commit page] --> B[Popup: Ready to analyze]
    B -->|click Analyze| C[Popup: Analyzing commit]
    C -->|success| D[Commit page: risk banner + badges in diff]
    C -->|service error / timeout| E[Popup: Analysis error]
    C -->|language not supported| F[Popup: Unsupported language]
    E -->|Try again| C
    F -->|Back to Analyze| B
```

| State | Screen | Notes |
|---|---|---|
| Ready | Popup: Ready to analyze | Shows repo, commit title, short sha, language, file |
| Analyzing | Popup: Analyzing commit | Progress steps; analysis can take tens of seconds, so a timeout is required |
| Done | Commit page: High / Medium / Low risk | Banner "Risk: HIGH · N findings (M filtered)", badges at diff lines |
| Error | Popup: Analysis error | "Try again" repeats the request |
| Unsupported | Popup: Unsupported language | No analysis is run, "Back to Analyze" |

## Flow 2. Review a finding

1. User clicks a badge in the diff or "View finding".
2. Panel "Finding details" opens: rule name, CWE, file:line, model confidence, why flagged, suggested fix.
3. User chooses **Correct** or **False alarm**.
4. After **False alarm**: confirmation "Feedback saved", the finding becomes
   filtered, risk is recalculated, button changes to **Undo false alarm**.
5. **Undo false alarm** returns the finding to active results.

## Flow 3. Show filtered findings

The banner has a "Show filtered" switch. Off: only findings kept by the model.
On: findings hidden by ML or marked as false alarm by the user are shown
greyed out with the reason.

## Flow 4. History

- Popup shows "Recent analyses" (last items) and "View history".
- History & settings lists past analyses: commit title, short sha, repo, risk level, time.
- Empty state: "No history yet".

## Flow 5. Settings

- GitHub token (optional, for private repos; stored only on this device; never logged).
- Languages to analyze.
- Sensitivity: Low / Medium / High.
- "Save settings" confirms with "Token saved securely on this device".

## Open questions

- What does the popup show on a page that is not a GitHub commit?
- Which languages appear in settings: Figma shows Python and JavaScript, backend and model cover five.
- Does backend return filtered (FP) alerts, message, CWE, why/suggested fix? Needed for banner counters and the details panel.
- `POST /feedback` for False alarm / Undo is not implemented yet.