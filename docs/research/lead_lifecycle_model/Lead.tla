---------------------------- MODULE Lead ----------------------------
(* The life of one detection lead, from the detection backlog's rules. *)
VARIABLES phase, declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer

vars == <<phase, declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

Init ==
    /\ phase = "new"
    /\ declinedBefore \in BOOLEAN
    /\ newEvidence = FALSE
    /\ primaryRead = FALSE
    /\ reproduced = FALSE
    /\ nearMiss = FALSE
    /\ barPassed = FALSE
    /\ attacked = FALSE
    /\ contract \in BOOLEAN
    /\ maintainer = "none"

LookUpFresh ==
    /\ phase = "new" /\ (~declinedBefore \/ newEvidence)
    /\ phase' = "looked_up"
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

LookUpDeclined ==
    /\ phase = "new" /\ declinedBefore /\ ~newEvidence
    /\ phase' = "declined"
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

BringEvidence ==
    /\ phase = "declined" /\ ~newEvidence
    /\ phase' = "new" /\ newEvidence' = TRUE
    /\ UNCHANGED <<declinedBefore, primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

ReadPrimary ==
    /\ phase = "looked_up"
    /\ phase' = "sourced" /\ primaryRead' = TRUE
    /\ UNCHANGED <<declinedBefore, newEvidence, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

ReproduceMiss ==
    /\ phase = "sourced"
    /\ phase' = "reproduced" /\ reproduced' = TRUE
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, nearMiss, barPassed, attacked, contract, maintainer>>

AlreadyCaught ==
    /\ phase = "sourced"
    /\ phase' = "caught"
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

Defer ==
    /\ phase = "reproduced"
    /\ phase' = "deferred"
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

SampleArrives ==
    /\ phase = "deferred"
    /\ phase' = "reproduced"
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

Draft ==
    /\ phase = "reproduced"
    /\ phase' = "drafted" /\ nearMiss' = TRUE
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, barPassed, attacked, contract, maintainer>>

BarPasses ==
    /\ phase = "drafted"
    /\ phase' = "bar_passed" /\ barPassed' = TRUE
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, attacked, contract, maintainer>>

BarFails ==
    /\ phase = "drafted"
    /\ phase' = "declined" /\ declinedBefore' = TRUE /\ newEvidence' = FALSE
    /\ UNCHANGED <<primaryRead, reproduced, nearMiss, barPassed, attacked, contract, maintainer>>

ReviewBreaksIt ==
    /\ phase = "bar_passed"
    /\ phase' = "drafted" /\ barPassed' = FALSE
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, attacked, contract, maintainer>>

ReviewSurvives ==
    /\ phase = "bar_passed"
    /\ phase' = IF contract THEN "awaiting_maintainer" ELSE "built"
    /\ attacked' = TRUE
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, contract, maintainer>>

MaintainerYes ==
    /\ phase = "awaiting_maintainer"
    /\ phase' = "built" /\ maintainer' = "yes"
    /\ UNCHANGED <<declinedBefore, newEvidence, primaryRead, reproduced, nearMiss, barPassed, attacked, contract>>

MaintainerNo ==
    /\ phase = "awaiting_maintainer"
    /\ phase' = "declined" /\ maintainer' = "no" /\ declinedBefore' = TRUE /\ newEvidence' = FALSE
    /\ UNCHANGED <<primaryRead, reproduced, nearMiss, barPassed, attacked, contract>>

Done == phase \in {"built", "caught"} /\ UNCHANGED vars
Parked == phase = "declined" /\ newEvidence /\ UNCHANGED vars

Next == LookUpFresh \/ LookUpDeclined \/ BringEvidence \/ ReadPrimary \/ ReproduceMiss \/ AlreadyCaught
        \/ Defer \/ SampleArrives \/ Draft \/ BarPasses \/ BarFails \/ ReviewBreaksIt \/ ReviewSurvives
        \/ MaintainerYes \/ MaintainerNo \/ Done \/ Parked

Spec == Init /\ [][Next]_vars

BuiltOnlyWithEvidence == phase = "built" => (primaryRead /\ reproduced /\ nearMiss /\ barPassed /\ attacked)
ContractChangeNeedsMaintainer == (phase = "built" /\ contract) => maintainer = "yes"
DeclinedStaysDeclinedWithoutEvidence == (declinedBefore /\ phase \notin {"new", "declined"}) => (newEvidence \/ maintainer = "none")
NoPatternBeforeNearMiss == phase \in {"bar_passed", "awaiting_maintainer", "built"} => nearMiss
=====================================================================
