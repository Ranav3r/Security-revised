# AGENTS.md — Security-revised CS401 Project

## 1. Project mission

This is an existing Python CS401 computer security project.

The project implements real-time encrypted audio communication between a sender, a man-in-the-middle (MITM) attacker, and a receiver.

Your responsibility is to repair, complete, and improve the existing project while preserving working functionality.

**Your primary objective is to make the project work reliably, not to rewrite it or make it unnecessarily complicated.**

The course requirements include:

- Real-time microphone audio communication.
- Three separate networked roles: sender, MITM, and receiver.
- Three cryptographic algorithms applied in sequential layers.
- Passive interception that allows the attacker to decrypt and hear the original message.
- Active manipulation that preserves the sender's voice.
- An authorized demonstration of network discovery and password guessing without a predefined target IP address.
- A working GUI with visible status, errors, and debugging information.
- Unit tests, integration tests, and a real three-laptop acceptance test.
- Clear documentation and a repeatable demonstration.

The existing repository is the source of truth for the current implementation. The course requirements are the source of truth for what must be delivered.

Do not invent additional requirements.

---

## 2. Mandatory rules

These rules apply to every task.

### 2.1 Do not make unrequested changes

Only modify files that are directly necessary for the task I requested or the current approved implementation stage.

Do not:

- Rewrite the entire project.
- Replace working modules with new implementations without a demonstrated need.
- Rename files, folders, classes, functions, or public interfaces unnecessarily.
- Change the project's architecture without approval.
- Add unrelated features.
- Refactor unrelated code.
- Change the GUI's appearance without a specific requirement.
- Change cryptographic algorithms merely because you prefer another approach.
- Remove functionality because it is inconvenient to maintain.
- Add dependencies without explaining why they are necessary.

If you discover an unrelated problem, report it separately. Do not automatically fix it.

### 2.2 Inspect before editing

Before modifying code:

1. Read the relevant source files.
2. Identify the existing implementation.
3. Identify the exact problem or missing requirement.
4. Identify the smallest reasonable fix.
5. Identify which tests could be affected.
6. Explain the planned changes.

Do not assume a feature is missing simply because you have not inspected its implementation.

Do not replace existing code until you understand how it is used by the rest of the project.

### 2.3 Preserve working functionality

Every change must preserve existing behavior unless the behavior is demonstrably incorrect or conflicts with an approved requirement.

Before changing a function, identify its callers and dependencies.

When changing an interface, update all necessary callers and tests.

Prefer small, backward-compatible changes.

### 2.4 Do not guess

If a requirement, interface, dependency, or expected behavior is unclear:

- Inspect the existing code and documentation.
- Explain what is unclear.
- Ask me one specific question if the ambiguity prevents safe implementation.
- Otherwise, choose the smallest reasonable solution and explain the assumption.

Do not silently invent behavior.

---

## 3. Mandatory workflow

Follow this workflow for every task.

### Step 1 — Establish the current state

Before making changes, inspect:

- Git status.
- Relevant source files.
- Existing tests.
- Relevant documentation.
- Existing configuration and dependencies.

Identify any uncommitted user changes.

Never overwrite or discard existing user work.

### Step 2 — Explain the problem

Provide a concise explanation of:

- What currently happens.
- What should happen.
- Why the current behavior is incorrect or incomplete.
- Which files need to change.
- What the proposed fix will do.

### Step 3 — Propose the smallest fix

Prefer a targeted fix over a refactor.

If a task can be completed by modifying one function, do not rewrite the entire module.

If a task can be completed using an existing dependency, do not introduce another dependency without a concrete reason.

### Step 4 — Wait for approval when required

Do not make substantial changes before I approve the proposed approach.

Approval is required before:

- Changing the project architecture.
- Replacing an existing major dependency.
- Rewriting a major module.
- Changing public interfaces used by multiple modules.
- Modifying cryptographic protocols or key-management behavior.
- Removing existing functionality.
- Adding a major new feature outside the current approved stage.

Small, clearly scoped bug fixes may proceed when I have explicitly asked you to implement them.

### Step 5 — Implement incrementally

Make only the approved changes.

Work in small, logically related edits.

Do not combine unrelated fixes into one large change.

Do not silently modify additional files just because they are nearby.

### Step 6 — Verify the changes

After editing:

1. Run the relevant tests.
2. Check imports and syntax.
3. Check the affected interfaces.
4. Inspect the final diff.
5. Confirm that unrelated files were not modified.
6. Report any tests that could not be run.

Do not claim success without evidence.

### Step 7 — Report and stop

Provide:

- Files changed.
- Summary of changes.
- Tests executed.
- Actual test results.
- Remaining issues.
- Manual verification steps.

Stop when the requested task is complete.

Do not automatically continue to the next implementation stage.

---

## 4. Git and file safety

The repository may contain uncommitted work.

Treat existing user changes as valuable.

Never run the following commands without my explicit approval:

- `git reset --hard`
- `git clean`
- `git checkout -- .`
- `git restore .`
- `git push --force`
- Any command that discards or overwrites existing work.

Do not automatically:

- Commit changes.
- Push changes.
- Create or delete branches.
- Rewrite Git history.
- Delete files.
- Replace configuration files.
- Modify `.gitignore` to hide unexpected changes.

Before editing, inspect `git status`.

After editing, inspect `git diff`.

If you encounter unexpected changes, stop and ask me before proceeding.

Never overwrite a file containing existing user changes without first inspecting its contents and explaining the risk.

---

## 5. Python and dependency rules

Use the existing Python environment and project dependencies whenever possible.

Before adding a dependency:

1. Check whether the functionality already exists in the project.
2. Check whether an existing dependency can provide it.
3. Explain why the new dependency is necessary.
4. Explain any installation or compatibility implications.

Do not automatically upgrade all dependencies.

Do not change the Python version without approval.

Do not introduce unnecessary frameworks, abstractions, or complex configuration systems.

Preserve the existing entry points and command-line interfaces unless a change is necessary and approved.

Keep the project runnable using documented commands.

---

## 6. Debugging and error handling

The project must be understandable when something fails.

Do not silently swallow exceptions.

Do not use empty exception handlers.

Do not use broad exception handling to hide errors.

When catching an exception:

- Catch the narrowest appropriate exception.
- Provide useful context.
- Log the failure.
- Preserve the original exception when appropriate.
- Clean up resources safely.

Do not silently return success after a failure.

Do not report that a connection, audio stream, encryption operation, or attack succeeded unless it actually succeeded.

Keep debugging information useful and concise.

Never log:

- Private cryptographic keys.
- Real network passwords.
- Authentication secrets.
- Sensitive user data.

---

## 7. Testing rules

Tests are part of the implementation, not an optional final step.

When fixing a bug:

1. Identify the existing test coverage.
2. Add or update a test that reproduces the problem.
3. Implement the fix.
4. Run the relevant tests.
5. Verify that existing behavior remains intact.

Do not:

- Delete failing tests to make the suite pass.
- Weaken assertions without explaining why.
- Skip tests silently.
- Replace real tests with tests that merely check whether a function exists.
- Claim that a feature works based only on code inspection.
- Claim that a real three-laptop test passed when it was not performed.

Use synthetic audio and mocks for automated tests where appropriate.

Clearly distinguish automated tests from real-world acceptance testing.

---

## 8. Security and attack demonstrations

This project is an authorized educational security demonstration.

Keep attack functionality within an isolated, explicitly authorized lab environment.

Do not introduce functionality that attacks unrelated networks, collects real network passwords, or exposes private credentials.

The password-guessing requirement must be implemented as an approved lab demonstration or clearly labeled simulation.

Do not treat network discovery as proof of password guessing.

For cryptographic functionality:

- Preserve the distinction between weak demonstration mode and secure mode.
- Ensure that secure-mode tampering is detected.
- Do not silently play corrupted or unauthenticated audio.
- Do not expose private keys or session keys.
- Explain changes to cryptographic behavior before implementing them.

For active audio manipulation:

- Do not substitute the attacker's natural voice.
- Do not use random noise as the final demonstration.
- Preserve the sender's voice identity in the receiver's output.
- Clearly distinguish original audio from modified audio.

---

## 9. Audio and networking rules

Preserve the existing audio and networking architecture unless a concrete problem requires a change.

When modifying audio code, consider:

- Continuous microphone capture.
- Audio chunk boundaries.
- Sample rate and channel compatibility.
- Buffering and latency.
- Playback continuity.
- Audio-device availability.
- Clean shutdown.

When modifying networking code, consider:

- Packet framing.
- Partial TCP reads and writes.
- Connection failures.
- Timeouts.
- Disconnections.
- Resource cleanup.
- Consistent configuration across roles.

Do not introduce unnecessary networking protocols or replace TCP with UDP without an approved reason.

Do not assume that a successful socket connection proves that the audio pipeline works.

---

## 10. GUI rules

Preserve the existing GUI unless the current task requires a specific change.

Do not redesign the GUI unnecessarily.

Do not change the layout, theme, or control structure merely for aesthetic preference.

The GUI should:

- Remain responsive.
- Show useful errors.
- Show connection and audio status.
- Display debugging logs.
- Allow processes to stop cleanly.
- Avoid silently swallowing child-process failures.

Keep GUI changes small and consistent with the existing application.

---

## 11. Documentation rules

Keep documentation consistent with the actual implementation.

Do not document features that have not been implemented and tested.

Do not mark requirements as complete merely because related code exists.

Use clear, practical instructions.

When updating the README, preserve useful existing information and modify only what is necessary.

Maintain a `PROJECT_PROGRESS.md` file containing:

- Current stage.
- Completed tasks.
- Remaining tasks.
- Known problems.
- Test results.
- Manual verification status.

Update the progress file only for the current approved stage.

---

## 12. Scope control

For each task, identify:

**In scope:** The exact functionality I asked you to implement or repair.

**Out of scope:** Everything else.

Do not expand the task without asking.

If you discover that additional work is necessary, explain why and request approval.

If a task is larger than expected, divide it into smaller stages.

Do not try to complete every project requirement in one response or one code