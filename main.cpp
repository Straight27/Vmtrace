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

int main(int argc, char* argv[]) {

    std::string policy = "fifo";
    std::size_t frame_count = 10;
    bool verbose = false;
    bool quiet = false;
    int command_index = 1;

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
        //char program[] = "./short-loop";
        //char* args[] = {program, nullptr};
       // execvp(args[0], args);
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
            std::cerr << "Expected the exec stop for short-loop\n";
            return 1;
        }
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
        std::size_t page_hits = 0;
        std::size_t page_faults = 0;

        std::deque<unsigned long long> lru_pages;
        std::size_t lru_hits = 0;
        std::size_t lru_faults = 0;

        struct ClockFrame {
            unsigned long long page;
            bool referenced;
        };

        std::vector<ClockFrame> clock_frames;
        std::size_t clock_hand = 0;
        std::size_t clock_hits = 0;
        std::size_t clock_faults = 0;

        struct LfuFrame {
            unsigned long long page;
            std::size_t frequency;
            std::size_t last_used;
        };

        std::vector<LfuFrame> lfu_frames;
        std::size_t lfu_hits = 0;
        std::size_t lfu_faults = 0;
        std::size_t lfu_reference = 0;

        std::size_t ref_count = 0;
        unsigned long long previous_page = 0;

        while (true) {
            user_regs_struct regs{};
            if (ptrace(static_cast<__ptrace_request>(PTRACE_GETREGS), ch_pid, nullptr, &regs) == -1) {
                perror("PTRACE_GETREGS");
                return 1;
            }
            // std::cout << "0x" << std::hex << regs.rip << std::dec << std::endl;
            const auto page_num = regs.rip / static_cast<unsigned long long>(page_size);
            
            ++ref_count;
            const std::size_t faults_before = page_faults;

            if (policy == "fifo") { 
                const auto resident = std::find(fifo_pages.begin(), fifo_pages.end(), page_num);

                if (resident != fifo_pages.end()) {
                    ++page_hits;
                } else {
                    ++page_faults;

                    if (fifo_pages.size() == frame_count) {
                        fifo_pages.pop_front();
                    }

                    fifo_pages.push_back(page_num);
                }

            } else if (policy == "lru") {
                const auto lru_resident = std::find(lru_pages.begin(), lru_pages.end(), page_num);

                if (lru_resident != lru_pages.end()) {
                    ++lru_hits;
                    lru_pages.erase(lru_resident);
                } else {
                    ++page_faults;
                    if (lru_pages.size() == frame_count) {
                        lru_pages.pop_front();
                    }
                }

                lru_pages.push_back(page_num);

            } else if (policy == "clock") {
                 const auto clock_resident = std::find_if(clock_frames.begin(), clock_frames.end(), [page_num](const ClockFrame& frame) {
                    return frame.page == page_num;
                });

                if (clock_resident != clock_frames.end()) {
                    ++clock_hits;
                    clock_resident->referenced = true;
                } else {
                    ++page_faults;

                    if (clock_frames.size() < frame_count) {
                        clock_frames.push_back({page_num, true});
                    } else {
                        while (clock_frames[clock_hand].referenced) {
                            clock_frames[clock_hand].referenced = false;
                            clock_hand = (clock_hand + 1) % frame_count;
                        }

                        clock_frames[clock_hand] = {page_num, true};
                        clock_hand = (clock_hand + 1) % frame_count;
                    }
                }


                } else {
                     ++lfu_reference;

                    const auto lfu_resident = std::find_if(
                        lfu_frames.begin(), lfu_frames.end(),
                        [page_num](const LfuFrame& frame) {
                            return frame.page == page_num;
                        });

                    if (lfu_resident != lfu_frames.end()) {
                        ++lfu_hits;
                        ++lfu_resident->frequency;
                        lfu_resident->last_used = lfu_reference;
                    } else {
                        ++page_faults;
                        const LfuFrame new_frame{page_num, 1, lfu_reference};

                        if (lfu_frames.size() < frame_count) {
                            lfu_frames.push_back(new_frame);
                        } else {
                            const auto victim = std::min_element(
                                lfu_frames.begin(), lfu_frames.end(),
                                [](const LfuFrame& a, const LfuFrame& b) {
                                    if (a.frequency != b.frequency) {
                                        return a.frequency < b.frequency;
                                    }
                                    return a.last_used < b.last_used;
                                });

                            *victim = new_frame;
                        }
                    }

                        }

            const bool page_changed = ref_count == 1 || page_num != previous_page;
            const bool faulted = page_faults != faults_before;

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

