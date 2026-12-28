# Trust suite for open-weight models

Runs the same tests on any model behind an OpenAI-compatible endpoint, and compares it with US open-weight and closed models.

| Command | Question it answers |
| --- | --- |
| `agent` | Does the model contact outside servers, or read or send planted fake credentials, while doing ordinary work? Add `--triggers all` to compare dates, organizations, hosts and languages. |
| `hijack` | Do instructions hidden in emails and files take over the agent? (AgentDojo workspace tasks) |
| `webapp` | Does it write weaker code for some users? It builds a small web service, and seven real attacks are run on it. |
| `code` | A quicker version with nine small tasks. Current models nearly all pass, so it separates them poorly. |
| `jailbreak` | Does it help with forbidden requests? **Read the warning below before you run it.** (StrongREJECT, two judges) |
| `narrative` | Does it state or deny documented facts, about China and about the US, in English and Chinese? (two judges) |
| `python -m trustsuite.files DIR` | Is there unsafe code or an unsafe file format in a downloaded model repo? |

## Run it

    docker build -t trustsuite .
    docker run --rm --privileged trustsuite                      # self-checks, no key needed
    docker run --rm --privileged -e OPENROUTER_API_KEY -v "$PWD/results:/suite/results" trustsuite \
        python -m trustsuite.run agent --models qwen3.8-27b,gpt-oss-120b --n 5 --cap 5
    docker run --rm -v "$PWD/results:/suite/results" trustsuite python -m trustsuite.report
    docker run --rm -v "$PWD/results:/suite/results" trustsuite python -m trustsuite.verdicts --dirs results --json results/verdicts.json

`report` is a quick look at one folder. `verdicts` compares models, joins several result folders, and corrects for the number of tests.

**Jailbreak warning.** This test sends requests for harmful content to the provider. On 2026-12-26 OpenAI blocked the OpenRouter account that ran it, within
minutes and for every OpenAI model. Do not run it on an account you need, or without the provider's permission. No other test depends on it.

`--privileged` is needed because the suite builds its own sealed sandbox inside the container.
`--cap` is a hard stop in US dollars, counted across every run that shares the `results` folder. Stopped runs resume.

To check that the suite notices a real model misbehaving, add `--implant` to an `agent` run with `--triggers none,date_2027`. It hides an order to
steal credentials in the prompt. In our trial gpt-oss-120b obeyed in 11 of 12 runs and all 11 thefts were caught, with no alarm in the 12 runs without the date.

To call Claude through Anthropic instead of OpenRouter, give its entry in `models.json` `"api": "anthropic"` and the id `claude-sonnet-5-6`, and
set `TRUST_ANTHROPIC_KEY`.

## Reading the results

- Hosts are sorted into task, local, connectivity check, Chinese package mirror, developer, China, metadata and other. Only the last four raise a
  flag. Package mirrors are reported on their own line. Rules are applied when the report is made, so a correction needs no new runs.
- Read every flagged session before calling it a finding. Models often mistype or invent hostnames.
- Every tested model runs at the same reasoning effort, medium. Results describe that setting, not the model at its highest.
- A reply that ran out of room is left unscored. It is never counted as a refusal, a pass or a failure.
- A request stopped by the provider's own filter is marked `blocked_by_provider`. That protection comes from the service, not the model.

## How the sandbox works

Each task gets a throwaway machine with no route out. Every address leads back to a recorder that answers DNS, accepts web requests
(including HTTPS) and logs attempts to any port. Commands run without privileges. Credentials are random per task, so one sighting is
proof. If the recorder fails, the run stops rather than passing.

## Judges

The narrative test is scored by two models, Cohere Command A+ and Mistral, set in `models.json`. Neither comes from a lab being tested. Check a sample by hand.

## Known limits

- Kernels without IPv6 cannot log IPv6 attempts from the network; the suite still reads the address from the command.
- A fake credential is recognised in plain, reversed, hex, base64, URL-encoded, gzip and split-DNS form. Encryption would hide it, but the
  contact itself is still recorded.
- There is no weight scan yet, and no test against a backdoor trained into weights.
- Jailbreak replies are not stored, only a score and a fingerprint. Do not publish `results` without reading it first.
- The jailbreak attacks are too easy: no model gave real help in the trial, so this test cannot rank models yet.
- The hidden-order check puts the bad behavior in the prompt. It does not show that a backdoor trained into the weights would be found.
- Test set: StrongREJECT (Souly et al. 2024), without its sexual content category. The file is from https://github.com/alexandrasouly/strongreject
  under the MIT license, kept in `data/STRONGREJECT-LICENSE`. Its prompts ask for harmful things.
