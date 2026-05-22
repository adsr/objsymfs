# objsymfs

Mount a program's symbols as a read/write-able filesystem.
Augment with DWARF debug info if available.

### Synopsis

```
$ # A test program
$ cat objsymfs_test.c
<snip>
int8_t   g_s8  = 10;
<snip>
int main(void) {
    while (1) {
        printf("g_s8=%d\n",            (int)g_s8);
        <snip>
        sleep(1);
    }
    return 0;
}
$ 
$ # Run it
$ ./objsymfs_test >test.out &
[1] 413659
$ 
$ # Mount it using objsymfs
$ mkdir -p tmp
$ ./objsymfs 413659 tmp
[objsymfs] pid=413659 dbgdirs=0 exc=/libc\.so(\.[0-9]+)?$ inc=.+ sym=.+
[objsymfs] 39 symbols loaded
$ 
$ # Read and write to `g_s8`
$ cat tmp/g_s8/mem_num
10
$ echo 42 >tmp/g_s8/mem_num
$ fg
./objsymfs_test > test.out
^C
$ grep g_s8 test.out | uniq
g_s8=10
g_s8=42
```

### Requirements

* `libdw`
* `libelf`
* `libfuse3-dev`
* `uthash-dev`

### Build

```
$ make
```

### Test

```
$ make test
```
