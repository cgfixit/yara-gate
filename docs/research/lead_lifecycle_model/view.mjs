const names = {
  new: "New lead",
  looked_up: "Not on the declined list",
  declined: "Declined, reason recorded",
  sourced: "Primary source read",
  reproduced: "Miss reproduced beside a caught control",
  caught: "Already caught",
  deferred: "Deferred: needs a sample, reader, or corpus",
  drafted: "Near-miss written, change drafted",
  bar_passed: "Whole bar passed",
  awaiting_maintainer: "Waiting for the maintainer",
  built: "Built and recorded",
};
export const title = "One detection lead";
export const state = (v) => names[v.phase];
const steps = {
  LookUpFresh: "look it up in the backlog",
  LookUpDeclined: "look it up: already declined",
  BringEvidence: "new evidence against the recorded reason",
  ReadPrimary: "read the primary source",
  ReproduceMiss: "base revision misses it",
  AlreadyCaught: "base revision catches it",
  Defer: "no sample, reader, or corpus yet",
  SampleArrives: "the missing evidence arrives",
  Draft: "write the near-miss, then the change",
  BarPasses: "sweep, timing, pairs, probes all pass",
  BarFails: "the bar fails and no narrower change holds",
  ReviewBreaksIt: "an independent review breaks it",
  ReviewSurvives: null,
  MaintainerYes: "maintainer approves",
  MaintainerNo: "maintainer turns it down",
  Done: null,
  Parked: null,
};
export const step = (action, from, to) => {
  if (action === "ReviewSurvives") return to.phase === "built" ? "review survives, no contract change" : "review survives, changes a rule id, a severity, or a hold";
  return steps[action];
};
export const group = (v) => ({ built: "done", caught: "done", declined: "stop", deferred: "wait", awaiting_maintainer: "wait" }[v.phase] ?? "work");
export const colors = { done: "teal", stop: "tan", wait: "yellow", work: "blue" };
