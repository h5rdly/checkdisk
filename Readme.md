# checkdisk

A self-contained, pure-Python NTFS repair tool. 

`checkdisk` uses a native read/write engine to parse and rewrite on-disk NTFS structures directly. 
- multi-sector fixups 
- plan-then-commit atomicity 

## Install

```
pip install checkdisk
```

Or download `checkdisk.py` and run via `python checkdisk.py xx` 

## Quick start

`checkdisk` works on the raw (unmounted) device or an image file:

```sh
checkdisk list                        # find NTFS partitions (mounts nothing)
sudo umount /mnt/point                # get off the volume first
sudo setfacl -m u:$USER:rw /dev/sdXN  # or run the tool with sudo
checkdisk /f /dev/sdXN                # dry run: reports, writes nothing
checkdisk /f /dev/sdXN --really       # repair (each fix re-verified)
checkdisk /f /dev/sdXN                # confirm: expect 0 remaining
```

`/r` adds the full surface read. Running from the repo instead:
`python checkdisk.py /f ...`
