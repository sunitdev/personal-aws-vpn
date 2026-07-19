.PHONY: init setup up status down teardown start profile connect verify disconnect stop reset-keys check

init:
	pnpm install --frozen-lockfile

setup up status down teardown start profile connect verify disconnect stop reset-keys:
	node --import tsx src/cli.ts $@

check:
	pnpm run check
