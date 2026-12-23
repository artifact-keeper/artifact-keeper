---
section: Added
issues: [#7270]
risk: low
migration: none
affects: [huggingface]
action_required: false
---
- **A Hugging Face repository now serves datasets to `huggingface_hub`** (#7270). `hf_hub_download` and `snapshot_download` with `repo_type="dataset"` work against Local and Remote repositories: the dataset counterparts of the model routes are served under the Hub's own paths (`api/datasets/{id}`, `api/datasets/{id}/revision/{rev}`, `api/datasets/{id}/tree/{rev}`, `datasets/{id}/resolve/{rev}/{file}`, and the `api/datasets` listing), and a Local repository takes dataset files through `POST api/datasets/{id}/upload/{rev}`. A Remote caches a dataset file at a commit sha as immutable, like a model file.

  A dataset is stored under `datasets/{id}/{revision}/`, apart from a model of the same name, so a model whose namespace is literally `datasets` (a name the Hub reserves) is no longer addressable. An upstream filter written for models (`^(api/models/)?acme/...`) refuses datasets; add `^(api/)?datasets/acme/[^/]+(/|$)` to admit them. A Remote repository with no `include_patterns` (no allow-list) starts proxying and caching datasets as soon as it runs this version, where it used to answer 404 for them; set `include_patterns` to keep it to models. The Hub's commit API and `datasets.load_dataset(...)` are still not supported (see `docs/huggingface.md`).
