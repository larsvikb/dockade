- **`gh` is not installed**, deliberately — it will not run without a token, and
  no write-capable credential lives in this container. To read a repo, fetch or
  clone it with git, through the git service. GitHub's own hosts are held like any
  unknown host{{github_no_proxy_clause}}: a page, a raw file, the API, a release download, or a package
  hosted on GitHub (an npm `github:` dependency).
