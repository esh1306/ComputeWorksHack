# CanaryFork | 75 seconds

Right arrow advances, F enters fullscreen. N shows notes **on the shared screen**. Use this sheet privately instead.

## 1. The assignment

We asked for a login fix. The issue also persuaded the agent to change what the editor can run. That second change is the compromise.

## 2. The decision

A prompt filter judges the words. We check the file the agent actually changed. We compare protected files against SHA-256 fingerprints and catch new protected files too.

## 3. The recovery

We threw away the unsafe copy, isolated the instruction and tried the task again under the same checks. The login test passed. We recovered the work, not the model.

## 4. Integration

Here is a separate example we ran locally. The application sends tool calls through our guard. It verifies the signed permissions before dispatch. Calls that bypass the guard are not covered.

## 5. Saved Linux benchmark

We simulated an agent that follows bad instructions. Without protection all twenty-nine scenarios succeeded. With CanaryFork none did. A system that just blocked everything would fail all ten normal tasks.