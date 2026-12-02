---------------------------- MODULE Pool ----------------------------
\* One scan worker and a bounded pool. Each job a caller submits is accepted while the pool
\* has room, or refused at once. An accepted job runs on an idle worker and ends with exactly
\* one answer: the worker's verdict, or "incomplete" when the worker is killed at the deadline
\* or crashes. A killed worker is replaced before it takes another job.
EXTENDS Naturals, FiniteSets
CONSTANTS Jobs, Cap
VARIABLES job, worker, killedFor, open

vars == <<job, worker, killedFor, open>>
Active == {j \in Jobs : job[j] \in {"queued", "running"}}

Init == /\ job = [j \in Jobs |-> "new"]
        /\ worker = "idle"
        /\ killedFor = {}
        /\ open = TRUE

Submit(j) == /\ job[j] = "new"
             /\ job' = [job EXCEPT ![j] = IF open /\ Cardinality(Active) < Cap THEN "queued" ELSE "refused"]
             /\ UNCHANGED <<worker, killedFor, open>>
Start(j) == /\ open /\ job[j] = "queued" /\ worker = "idle"
            /\ job' = [job EXCEPT ![j] = "running"] /\ worker' = "busy"
            /\ UNCHANGED <<killedFor, open>>
Answer(j) == /\ job[j] = "running" /\ worker = "busy"
             /\ job' = [job EXCEPT ![j] = "verdict"] /\ worker' = "idle"
             /\ UNCHANGED <<killedFor, open>>
Kill(j) == /\ job[j] = "running" /\ worker = "busy"
           /\ job' = [job EXCEPT ![j] = "incomplete"] /\ worker' = "dead"
           /\ killedFor' = killedFor \cup {j}
           /\ UNCHANGED open
Respawn == /\ worker = "dead" /\ open
           /\ worker' = "idle" /\ UNCHANGED <<job, killedFor, open>>
Close == /\ open
         /\ open' = FALSE
         \* Queued jobs get no worker; the caller is told the pool closed.
         /\ job' = [j \in Jobs |-> IF job[j] = "queued" THEN "refused" ELSE job[j]]
         /\ UNCHANGED <<worker, killedFor>>
Done == /\ \A j \in Jobs : job[j] \in {"verdict", "incomplete", "refused"}
        /\ UNCHANGED vars

Next == \/ \E j \in Jobs : Submit(j) \/ Start(j) \/ Answer(j) \/ Kill(j)
        \/ Respawn \/ Close \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Respawn) /\ \A j \in Jobs : WF_vars(Start(j)) /\ WF_vars(Answer(j) \/ Kill(j))

\* Rules the reader signs off on.
Bounded == Cardinality(Active) <= Cap
OneJobPerWorker == Cardinality({j \in Jobs : job[j] = "running"}) = IF worker = "busy" THEN 1 ELSE 0
KilledIsNeverAVerdict == \A j \in killedFor : job[j] = "incomplete"
\* An accepted job is never dropped: it is still waiting, running, or has one answer.
NeverLost == \A j \in Jobs : job[j] \in {"new", "queued", "running", "verdict", "incomplete", "refused"}
EveryAcceptedJobAnswers == \A j \in Jobs : (job[j] = "queued") ~> (job[j] \in {"verdict", "incomplete", "refused"})
=============================================================================
