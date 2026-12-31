---------------------------- MODULE Intake ----------------------------
\* One inbox submission, from drop to disposition.
\* Code: quarantine.intake, _finish_pending_intake, write_reports, _relocate.
\* The scanner's post-policy verdict is an input. Broken lets relocate skip the report.
EXTENDS Naturals

CONSTANTS Verdicts, Broken

VARIABLES place, verdict, report, marker

vars == <<place, verdict, report, marker>>

Init ==
    /\ place = "inbox"
    /\ verdict = "none"
    /\ report = FALSE
    /\ marker = FALSE

Intake ==
    /\ place = "inbox"
    /\ place' = "quarantine"
    /\ marker' = TRUE
    /\ UNCHANGED <<verdict, report>>

Scan ==
    /\ place = "quarantine"
    /\ verdict = "none"
    /\ verdict' \in Verdicts
    /\ UNCHANGED <<place, report, marker>>

WriteReport ==
    /\ place = "quarantine"
    /\ verdict /= "none"
    /\ ~report
    /\ report' = TRUE
    /\ UNCHANGED <<place, verdict, marker>>

Relocate ==
    /\ place = "quarantine"
    /\ verdict /= "none"
    /\ (report \/ Broken)
    /\ place' = CASE verdict = "incomplete" -> "quarantine"
                  [] verdict = "block" -> "blocked"
                  [] OTHER -> "clean"
    /\ marker' = FALSE
    /\ UNCHANGED <<verdict, report>>

Done ==
    /\ place \in {"clean", "blocked", "quarantine"}
    /\ verdict /= "none"
    /\ report
    /\ ~marker
    /\ UNCHANGED vars

Next == Intake \/ Scan \/ WriteReport \/ Relocate \/ Done

Spec == Init /\ [][Next]_vars

\* Downstream readers only see clean/. Advisory here is the default-policy admit.
CleanIsCompleteAdmit ==
    place = "clean" => (report /\ verdict \in {"clean", "advisory"})

BlockedIsHeld ==
    place = "blocked" => (report /\ verdict = "block")

IncompleteNeverLeavesQuarantine ==
    verdict = "incomplete" => place \in {"inbox", "quarantine"}

NoDispositionWithoutReport ==
    place \in {"clean", "blocked"} => report

FinishedIntakeClearsMarker ==
    (~marker /\ place /= "inbox") => report
=============================================================================
