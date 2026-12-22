# Security

## Report a bypass or vulnerability privately

Use [GitHub's private vulnerability report](https://github.com/eshanpandey/roguestop/security/advisories/new). Only you and the maintainer can see it.

If that page isn't available to you, open an issue that says only that you have a security report and want a private way to send it. Leave out all the details.

Please include:

- the RogueStop version, your system and your agent
- the exact command or tool call, and the policy if you changed it
- what RogueStop decided, and what you expected

Remove real passwords, tokens and keys first. A made-up value shows the problem just as well. Only test on your own machine and files.

## What counts

Report privately if someone could use it on purpose to get past RogueStop. For example:

- a dangerous command that is hidden or reworded so that it is allowed
- a way for an agent, a repository or tool output to switch checking off, loosen it, or allow its own command
- secrets that RogueStop writes to its log or shows in the dashboard
- access to the dashboard or proxy by someone who shouldn't have it

An ordinary command that it simply missed, or a safe one that it stopped, can go in a [public issue](https://github.com/eshanpandey/roguestop/issues/new/choose).

The [limits listed in the README](README.md#limits) are already known. A new, concrete example of one is still welcome.

## What happens next

One person maintains RogueStop. You should get a first reply within a week. Fixes go into the latest release only. You will be credited in the advisory unless you prefer not to be.
