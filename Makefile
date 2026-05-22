objsymfs_cflags:=-Wall -Wextra -g -O0 -DFUSE_USE_VERSION=31 -D_GNU_SOURCE $(foreach l,libelf libdw fuse3,$(shell pkg-config --cflags $(l))) $(CFLAGS) $(CPPFLAGS)
objsymfs_libs:=$(foreach l,libelf libdw fuse3,$(shell pkg-config --libs $(l)))

all: objsymfs test_lib.so objsymfs_test

objsymfs: objsymfs.c
	$(CC) $(objsymfs_cflags) -o $@ $< $(objsymfs_libs)

test_lib.so: test_lib.c test_lib.h
	$(CC) -shared -fPIC -g3 -O0 -o $@ test_lib.c

objsymfs_test: objsymfs_test.c test_lib.so test_lib.h
	$(CC) -g3 -O0 -o $@ objsymfs_test.c ./test_lib.so '-Wl,-rpath,$$ORIGIN'

test: objsymfs test_lib.so objsymfs_test
	./objsymfs_test.sh

format:
	clang-format -i objsymfs.c

clean:
	rm -f objsymfs test_lib.so objsymfs_test

.PHONY: all test format clean
