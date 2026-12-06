# Сборка «Рубежа»: программы eBPF (clang, CO-RE) → src/rubezh/bpfobj/*.o.
# Пользовательская часть — Python (src/rubezh), загрузка объектов через системную libbpf.
CLANG     ?= clang
PYTHON    ?= python3
# Ядро ≥ 6.19 собирается с -fms-extensions: в его BTF (vmlinux.h) встречаются вложенные
# безымянные структуры в стиле MS, без флага clang 18 считает их ошибкой.
BPF_CFLAGS = -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 -Ibpf \
             -fms-extensions -Wno-microsoft-anon-tag

BPF_SRC = $(wildcard bpf/*.c)
BPF_OBJ = $(patsubst bpf/%.c,src/rubezh/bpfobj/%.o,$(BPF_SRC))
BPF_HDR = $(filter-out bpf/vmlinux.h,$(wildcard bpf/*.h))

.PHONY: all test lint clean deb
all: $(BPF_OBJ)

bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

src/rubezh/bpfobj/%.o: bpf/%.c $(BPF_HDR) bpf/vmlinux.h
	@mkdir -p $(dir $@)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

lint:
	$(PYTHON) -m pyflakes src tests 2>/dev/null || $(PYTHON) -m py_compile src/rubezh/*.py

# Тесты eBPF требуют root (BPF_PROG_TEST_RUN).
test: all lint
	sudo PYTHONPATH=src $(PYTHON) -m pytest -q tests/bpf

# Пакет .deb (этап 9): dist/rubezh_<версия>_amd64.deb
deb: all
	tools/build-deb.sh dist

clean:
	rm -f src/rubezh/bpfobj/*.o
