# Contributing

To work on the tools, clone the repository and install the package in editable mode together with the development dependencies (`pytest` and `ruff`). The tests, the linter, and the formatter can then be executed as follows:

```shell
git clone https://github.com/jnidzwetzki/pg-lock-tracer
cd pg-lock-tracer
pip install -e . -r requirements_dev.txt

pytest
ruff check src tests
ruff format src tests
```

The download of debug information with debuginfod is tested with a local server. These tests need `gcc` and `libdebuginfod` and are skipped if they are not installed.
