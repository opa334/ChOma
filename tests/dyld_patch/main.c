#include <choma/CSBlob.h>
#include <choma/Host.h>
#include <mach-o/nlist.h>

char gDopamineUUID[] = (char[]){'D', 'O', 'P', 'A', 'M', 'I', 'N', 'E', 'D', 'O', 'P', 'A', 'M', 'I', 'N', 'E' };

int apply_dyld_patch(const char *dyldPath)
{
    Fat *dyldFat = fat_init_from_path(dyldPath, FAT_OPEN_WRITABLE);
    if (!dyldFat) return -1;

    __block int ret = 0;

    fat_enumerate_slices(dyldFat, ^(MachO *dyldMacho, bool *stop) {
        // Make AMFI flags always be `0xdf`, allows DYLD variables to always work
        __block uint64_t getAMFIAddr = 0;
        macho_enumerate_symbols(dyldMacho, ^(const char *name, uint8_t type, uint64_t vmaddr, bool *stop){
            if (!strcmp(name, "__ZN5dyld413ProcessConfig8Security7getAMFIERKNS0_7ProcessERNS_15SyscallDelegateE")) {
                getAMFIAddr = vmaddr;
            }
        });
        uint32_t getAMFIPatch[] = {
            0xd2801be0, // mov x0, 0xdf
            0xd65f03c0  // ret
        };

        if (getAMFIAddr == 0) {
            printf("Error: Failed patchfinding getAMFI\n");
            ret = -1;
            *stop =true;
        }

        macho_write_at_vmaddr(dyldMacho, getAMFIAddr, sizeof(getAMFIPatch), getAMFIPatch);

        // iOS 16+: Change LC_UUID to prevent the kernel from using the in-cache dyld
        macho_enumerate_load_commands(dyldMacho, ^(struct load_command loadCommand, uint64_t offset, void *cmd, bool *stop) {
            if (loadCommand.cmd == LC_UUID) {
                struct uuid_command *uuidCommand = (struct uuid_command *)cmd;
                memcpy(&uuidCommand->uuid, gDopamineUUID, sizeof(gDopamineUUID));
                macho_write_at_offset(dyldMacho, offset, loadCommand.cmdsize, uuidCommand);
                *stop = true;
            }
        });
    });

    fat_free(dyldFat);
    return ret;
}

void print_usage(char *executablePath) {
    printf("%s <path/to/dyld>\n", executablePath);
    exit(-1);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return -1;
    }

    const char *inputPath = argv[1];
    apply_dyld_patch(inputPath);
    return 0;
}