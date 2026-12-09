**Live: https://sjgant80-hub.github.io/pq-migrate/**

# Automated Post-Quantum Migration

Finds legacy crypto in your repos, opens tested migration pull requests to hybrid post-quantum, and checks the migration did not quietly keep the old lock.

| | |
| --- | --- |
| **sealing now** | the first sealed run: its number appears here when it lands, pass or fail |

```
node --test test/*.test.mjs     # the tests, the page build, the house standard
node scripts/make-page.mjs      # build index.html from page/ and the kernels
node scripts/seal.mjs           # freeze the kernels and the claims, before the run
```

<details><summary>How it is built</summary>

Built from [the house standard](https://github.com/sjgant80-hub/house-standard): a crystal hero, receipts, a stack,
a glass that runs on your device, and limits one click away. Claims are registered in [CLAIMS.md](CLAIMS.md) before
the run, a seal freezes everything that can change a result, every kernel is mutation-gated, and the page re-derives
every number in your browser.

</details>

MIT licence (holder Simon Gant). Built by Kar. Supplied by [AI Native Solutions](https://www.ai-nativesolutions.com).

Powered by the Konomi architecture, created by Thomas Frumkin.
