#include <iostream>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>
#include <sys/user.h>
#include <string>
#include <algorithm>
#include <deque>
#include <vector>
#include <iomanip>
#include <limits>

// Policy functions return true on a page fault and false on a hit.
bool access_fifo(std::deque<unsigned long long>& pages,
                 std::size_t frame_count,
                 unsigned long long page_num) {
    if (std::find(pages.begin(), pages.end(), page_num) != pages.end()) {
        return false;
    }

    if (pages.size() == frame_count) {
        pages.pop_front();
    }

    pages.push_back(page_num);
    return true;
}

// The front is least recently used. Every access moves its page to the back.
bool access_lru(std::deque<unsigned long long>& pages,
                std::size_t frame_count,
                unsigned long long page_num) {
    const auto resident = std::find(pages.begin(), pages.end(), page_num);
    const bool fault = resident == pages.end();

    if (!fault) {
        pages.erase(resident);
    } else if (pages.size() == frame_count) {
        pages.pop_front();
    }

    pages.push_back(page_num);
    return fault;
}

struct ClockFrame {
    unsigned long long page;
    bool referenced;
};

bool access_clock(std::vector<ClockFrame>& frames,
                  std::size_t& hand,
                  std::size_t frame_count,
                  unsigned long long page_num) {
    const auto resident = std::find_if(
        frames.begin(), frames.end(),
        [page_num](const ClockFrame& frame) {
            return frame.page == page_num;
        });

    if (resident != frames.end()) {
        resident->referenced = true;
        return false;
    }

    if (frames.size() < frame_count) {
        frames.push_back({page_num, true});
        return true;
    }
    
    // Give each referenced frame a second chance by clearing its bit and advancing.
    while (frames[hand].referenced) {
        frames[hand].referenced = false;
        hand = (hand + 1) % frame_count;
    }

    frames[hand] = {page_num, true};
    hand = (hand + 1) % frame_count;
    return true;
}

struct LfuFrame {
    unsigned long long page;
    std::size_t frequency;
    std::size_t last_used;
};

bool access_lfu(std::vector<LfuFrame>& frames,
                std::size_t frame_count,
                unsigned long long page_num,
                std::size_t ref_count) {
    const auto resident = std::find_if(
        frames.begin(), frames.end(),
        [page_num](const LfuFrame& frame) {
            return frame.page == page_num;
        });

    if (resident != frames.end()) {
        ++resident->frequency;
        resident->last_used = ref_count;
        return false;
    }

    // Count the access that loaded the page as its first reference.
    const LfuFrame new_frame{page_num, 1, ref_count};

    if (frames.size() < frame_count) {
        frames.push_back(new_frame);
        return true;
    }
    
    // Evict the least frequently used page, breaking ties by oldest last use.
    const auto victim = std::min_element(
        frames.begin(), frames.end(),
        [](const LfuFrame& a, const LfuFrame& b) {
            if (a.frequency != b.frequency) {
                return a.frequency < b.frequency;
            }
            return a.last_used < b.last_used;
        });

    *victim = new_frame;
    return true;
}

int main(int argc, char* argv[]) {

    std::string policy = "fifo";
    std::size_t frame_count = 10;
    bool verbose = false;
    bool quiet = false;
    int command_index = 1;

    // Parse vmtrace options up to the target command. Pass the remaining arguments to execvp.
    while (command_index < argc) {
        const std::string option = argv[command_index];

        if (option == "--") {
            ++command_index;
            break;
        }
        if (option.empty() || option[0] != '-') {
            break;
        }

        ++command_index;
        if (option == "-v") {
            verbose = true;
        } else if (option == "-q") {
            quiet = true;
        } else if (option == "-p") {
            if (command_index == argc) {
                std::cerr << "-p requires fifo, lru, clock, or lfu\n";
                return 1;
            }
            policy = argv[command_index++];
            if (policy != "fifo" && policy != "lru" &&
                policy != "clock" && policy != "lfu") {
                std::cerr << "Unknown policy: " << policy << '\n';
                return 1;
            }
        } else if (option == "-n") {
            if (command_index == argc) {
                std::cerr << "-n requires a positive frame count\n";
                return 1;
            }
            const std::string count = argv[command_index++];
            if (count.empty() || count.find_first_not_of("0123456789") != std::string::npos) {
                std::cerr << "Invalid frame count: " << count << '\n';
                return 1;
            }

            std::size_t parsed = 0;
            for (char digit : count) {
                const auto value = static_cast<std::size_t>(digit - '0');
                if (parsed > (std::numeric_limits<std::size_t>::max() - value) / 10) {
                    std::cerr << "Frame count is too large\n";
                    return 1;
                }
                parsed = parsed * 10 + value;
            }
            if (parsed == 0) {
                std::cerr << "Frame count must be greater than zero\n";
                return 1;
            }
            frame_count = parsed;
        } else {
            std::cerr << "Unknown vmtrace option: " << option << '\n';
            return 1;
        }
    }

    if (command_index == argc) {
        std::cerr << "Usage: " << argv[0]
                  << " [-p fifo|lru|clock|lfu] [-n frames] [-v] [-q] command [args...]\n";
        return 1;
    }
    // find page size 
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        std::cerr << "Could not determine the system page size\n";
        return 1;
    }
    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        execvp(argv[command_index], argv + command_index);
        perror("execvp");
        _exit(127);
    } else {
        int status = 0;
        if (waitpid(ch_pid, &status, 0) == -1) {
            perror("waitpid for initial stop");
            return 1;
        }
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) {
            std::cerr << "Expected the child's initial SIGSTOP\n";
            return 1;
        }

        if (ptrace(static_cast<__ptrace_request>(PTRACE_SETOPTIONS), ch_pid, nullptr, PTRACE_O_TRACEEXEC | PTRACE_O_TRACESYSGOOD ) == -1) {
            perror("PTRACE_SETOPTIONS");
            return 1;
        }
        if (ptrace(static_cast<__ptrace_request>(PTRACE_CONT),
                   ch_pid, nullptr, nullptr) == -1) {
            perror("PTRACE_CONT");
            return 1;
        }

        if (waitpid(ch_pid, &status, 0) == -1) {
            perror("waitpid for exec stop");
            return 1;
        }
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP || (status >> 16) != PTRACE_EVENT_EXEC) {
            std::cerr << "Expected the exec stop for " << argv[command_index] << '\n';
            return 1;
        }

        // Finish execve before single-stepping so the entry address is recorded only once.
        if (ptrace(static_cast<__ptrace_request>(PTRACE_SYSCALL), ch_pid, nullptr, nullptr) == -1) {
            perror("PTRACE_SYSCALL for execve exit");
            return 1;
        }

        if (waitpid(ch_pid, &status, 0) == -1) {
            perror("waitpid for execve exit");
            return 1;
        }

        if (!WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80)) {
            std::cerr << "Expected the execve syscall-exit stop\n";
            return 1;
        }

        std::deque<unsigned long long> fifo_pages;
        std::deque<unsigned long long> lru_pages;
        std::vector<ClockFrame> clock_frames;
        std::size_t clock_hand = 0;
        std::vector<LfuFrame> lfu_frames;

        std::size_t page_faults = 0;
        std::size_t ref_count = 0;
        unsigned long long previous_page = 0;       

    while (true) {
            user_regs_struct regs{};
            if (ptrace(static_cast<__ptrace_request>(PTRACE_GETREGS), ch_pid, nullptr, &regs) == -1) {
                perror("PTRACE_GETREGS");
                return 1;
            }
            // RIP points to the next instruction. Dividing by the page size drops the page offset.            
            const auto page_num = regs.rip / static_cast<unsigned long long>(page_size);
            
            ++ref_count;
            bool faulted;
            if (policy == "fifo") {
                faulted = access_fifo(fifo_pages, frame_count, page_num);
            } else if (policy == "lru") {
                faulted = access_lru(lru_pages, frame_count, page_num);
            } else if (policy == "clock") {
                faulted = access_clock(clock_frames, clock_hand, frame_count, page_num);
            } else {
                faulted = access_lfu(lfu_frames, frame_count, page_num, ref_count);
            }

            if (faulted) {
                ++page_faults;
            }
            
            // Compare consecutive references for display. A page change can still be a hit.
            const bool page_changed = ref_count == 1 || page_num != previous_page;

            // Quiet mode takes precedence and prints only fault events during tracing.
            if (quiet) {
                if (faulted) {
                    std::cout << "Page Fault #" << page_faults << " at "
                              << std::hex << page_num << std::dec << std::endl;
                }
            } else if (verbose || page_changed) {
                std::cout << '[' << ref_count << '/' << page_faults << "] at "
                          << std::hex << regs.rip;
                if (page_changed) {
                    std::cout << " Page " << page_num;
                }
                std::cout << std::dec << std::endl;
            }

            previous_page = page_num;

            if (ptrace(static_cast<__ptrace_request>(PTRACE_SINGLESTEP), ch_pid, nullptr, nullptr) == -1) {
                perror("PTRACE_SINGLESTEP");
                return 1;
            }

            if (waitpid(ch_pid, &status, 0) == -1) {
                perror("waitpid after single-step");
                return 1;
            }

            if (WIFEXITED(status)) {
                const double fault_percent = ref_count == 0
                    ? 0.0
                    : 100.0 * page_faults / ref_count;

                std::cout << "Page Allocation: " << frame_count
                          << ", RefCount: " << ref_count
                          << ", Page Faults: " << page_faults
                          << " (" << std::fixed << std::setprecision(4)
                          << fault_percent << "%)\n";                
                return WEXITSTATUS(status);
            }
            if (WIFSIGNALED(status)) {
                std::cerr << "Child terminated by signal " << WTERMSIG(status) << '\n';
                return 1;
            }
            if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
                std::cerr << "Expected a single-step stop\n";
                return 1;
            }
        }
    }
        return 0;
    }

