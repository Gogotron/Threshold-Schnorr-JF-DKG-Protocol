EXE = main

all: build

build:
	@cd src && $(MAKE)
	@cp -f src/$(EXE) .

clean:
	@cd src && $(MAKE) clean
	@rm -rf $(EXE) cache netdata

help:
	@echo "Makefile usage :"
	@echo "- make [all]	run the target \`build'"
	@echo "- make build	build the executable file \`main' recursively in the directory \`src/'"
	@echo "- make clean	remove all files produced by compilation"
	@echo "- make help	display this help"

.PHONY: all build clean help
