----------------------------- MODULE Intake -----------------------------
EXTENDS Naturals

CONSTANTS Broken

VARIABLES place, verdict, report, reportCurrent, marker, resubmits

vars == <<place, verdict, report, reportCurrent, marker, resubmits>>

Places == {"inbox", "quarantine", "clean", "blocked"}
Verdicts == {"none", "clean", "advisory", "block", "incomplete"}
AdmitVerdicts == {"clean", "advisory"}

TypeOK ==
    /\ place \in Places
    /\ verdict \in Verdicts
    /\ report \in Verdicts
    /\ reportCurrent \in BOOLEAN
    /\ marker \in BOOLEAN
    /\ resubmits \in 0..1

Init ==
    /\ place = "inbox"
    /\ verdict = "none"
    /\ report = "none"
    /\ reportCurrent = FALSE
    /\ marker = FALSE
    /\ resubmits = 0

Intake ==
    /\ place = "inbox"
    /\ ~marker
    /\ place' = "quarantine"
    /\ verdict' = "none"
    /\ reportCurrent' = FALSE
    /\ marker' = TRUE
    /\ UNCHANGED <<report, resubmits>>

Scan ==
    /\ place = "quarantine"
    /\ marker
    /\ verdict = "none"
    /\ verdict' \in {"clean", "advisory", "block", "incomplete"}
    /\ reportCurrent' = FALSE
    /\ UNCHANGED <<place, report, marker, resubmits>>

WriteReport ==
    /\ place = "quarantine"
    /\ marker
    /\ verdict /= "none"
    /\ ~reportCurrent
    /\ report' = verdict
    /\ reportCurrent' = TRUE
    /\ UNCHANGED <<place, verdict, marker, resubmits>>

Relocate ==
    /\ place = "quarantine"
    /\ marker
    /\ verdict \in {"clean", "advisory", "block"}
    /\ (reportCurrent \/ Broken)
    /\ place' = IF verdict \in AdmitVerdicts THEN "clean" ELSE "blocked"
    /\ UNCHANGED <<verdict, report, reportCurrent, marker, resubmits>>

ClearMarker ==
    /\ marker
    /\ \/ place \in {"clean", "blocked"}
       \/ (place = "quarantine" /\ reportCurrent /\ verdict = "incomplete")
    /\ marker' = FALSE
    /\ verdict' = "none"
    /\ reportCurrent' = FALSE
    /\ UNCHANGED <<place, report, resubmits>>

Crash ==
    /\ marker
    /\ (verdict /= "none" \/ reportCurrent)
    /\ verdict' = "none"
    /\ reportCurrent' = FALSE
    /\ UNCHANGED <<place, report, marker, resubmits>>

Resubmit ==
    /\ ~marker
    /\ place \in {"clean", "blocked", "quarantine"}
    /\ resubmits < 1
    /\ place' = "quarantine"
    /\ verdict' = "none"
    /\ reportCurrent' = FALSE
    /\ marker' = TRUE
    /\ resubmits' = resubmits + 1
    /\ UNCHANGED report

Done ==
    /\ ~marker
    /\ place /= "inbox"
    /\ UNCHANGED vars

Next ==
    \/ Intake
    \/ Scan
    \/ WriteReport
    \/ Relocate
    \/ ClearMarker
    \/ Crash
    \/ Resubmit
    \/ Done

Spec == Init /\ [][Next]_vars

CleanIsCompleteAdmit ==
    (place = "clean") => (report \in AdmitVerdicts)

BlockedIsHeld ==
    (place = "blocked") => (report = "block")

IncompleteNeverLeavesQuarantine ==
    (report = "incomplete" /\ ~marker) => (place = "quarantine")

NoDispositionWithoutReport ==
    (place \in {"clean", "blocked"}) => (report /= "none")

SettledHasReport ==
    (~marker /\ place /= "inbox") => (report /= "none")

=========================================================================
