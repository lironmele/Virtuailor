// Reads the values that Virtuailor needs from a Time Travel Debugging recording (.run).
//
//     VirtuailorTrace.exe <recording.run> <calls file> <results file>
//
// The calls file is written by ReplayTool.py. Its first line describes the binary (all numbers are hexadecimal):
//     <file name> \t <PE timestamp> \t <image size>
// Each of the others is one of:
//     load \t <offset in the image> \t <register> \t <displacement>
//         An instruction that loads a function's address from [register + displacement], where the register points
//         into a vtable. The displacement can be negative.
//     iid \t <offset in the image>
//         The ID of a COM interface, in the binary's data
//
// Each line of the results file is one of:
//     value \t <offset in the image> \t <register's value, as an offset in the same image>
//     outside \t <offset in the image> \t <location of the register's value> \t <location of the function>
//         For calls that involve another module: the table or the function is in it. A location is
//         <file name> \t <PE timestamp> \t <offset in that module>
//         The file name is "*" for the binary itself, and "-" when it isn't in any module: a table on the heap,
//         where the offset is its address, or a function whose address isn't in the recording.
//     interface \t <offset of the interface's ID in the image> \t <location of the vtable>
//         The binary asked for this interface, and got an object with this vtable
// Everything else, such as tables on the heap with the binary's own functions, is left out.
//
// Progress is printed as "progress <percent>" lines, and errors go to stderr.

#include <TTD/IReplayEngineStl.h>
#include <TTD/IReplayEngineRegisters.h>

#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace TTD;
using namespace TTD::Replay;

struct Register
{
    size_t Offset;
    size_t Size;
};

struct Load
{
    Register Base;
    int64_t  Displacement;
};

struct Image
{
    uint64_t    Base;
    uint64_t    End;
    SequenceId  Load;
    SequenceId  Unload;
    std::string Name;
    uint32_t    Timestamp;
    bool        IsTarget;

    bool Contains(uint64_t address, SequenceId time) const
    {
        return address >= Base && address < End && time >= Load && time <= Unload;
    }
};

struct Calls
{
    std::string                        ModuleName;
    uint32_t                           Timestamp;
    uint64_t                           ImageSize;
    std::unordered_map<uint64_t, Load> Loads;  // by the instruction's offset in the image
    std::unordered_set<uint64_t>       InterfaceIds;
};

static std::string ToUtf8(std::wstring const& text)
{
    int const size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string result(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), result.data(), size, nullptr, nullptr);
    return result;
}

static std::string FileName(Module const& module)
{
    std::wstring const path(module.pName, module.NameLength);
    return ToUtf8(path.substr(path.find_last_of(L"\\/") + 1));
}

static Register FindRegister(std::string const& name, uint16_t architecture)
{
#define REGISTER(type, text, field) if (name == text) return { offsetof(type, field), sizeof(type::field) }
    switch (architecture)
    {
    case PROCESSOR_ARCHITECTURE_AMD64:
        REGISTER(AMD64_CONTEXT, "rax", Rax); REGISTER(AMD64_CONTEXT, "rbx", Rbx);
        REGISTER(AMD64_CONTEXT, "rcx", Rcx); REGISTER(AMD64_CONTEXT, "rdx", Rdx);
        REGISTER(AMD64_CONTEXT, "rsi", Rsi); REGISTER(AMD64_CONTEXT, "rdi", Rdi);
        REGISTER(AMD64_CONTEXT, "r8", R8);   REGISTER(AMD64_CONTEXT, "r9", R9);
        REGISTER(AMD64_CONTEXT, "r10", R10); REGISTER(AMD64_CONTEXT, "r11", R11);
        REGISTER(AMD64_CONTEXT, "r12", R12); REGISTER(AMD64_CONTEXT, "r13", R13);
        REGISTER(AMD64_CONTEXT, "r14", R14); REGISTER(AMD64_CONTEXT, "r15", R15);
        break;
    case PROCESSOR_ARCHITECTURE_INTEL:
        REGISTER(X86_NT5_CONTEXT, "eax", Eax); REGISTER(X86_NT5_CONTEXT, "ebx", Ebx);
        REGISTER(X86_NT5_CONTEXT, "ecx", Ecx); REGISTER(X86_NT5_CONTEXT, "edx", Edx);
        REGISTER(X86_NT5_CONTEXT, "esi", Esi); REGISTER(X86_NT5_CONTEXT, "edi", Edi);
        break;
    case PROCESSOR_ARCHITECTURE_ARM64:
        for (size_t i = 0; i < 29; ++i)
        {
            if (name == "x" + std::to_string(i))
            {
                return { offsetof(ARM64_CONTEXT, X) + i * sizeof(uint64_t), sizeof(uint64_t) };
            }
        }
        break;
    }
#undef REGISTER
    throw std::runtime_error("The recording's processor doesn't have a register named " + name
                             + ". Is it a recording of the same binary?");
}

static Calls ReadCalls(wchar_t const* path, uint16_t architecture)
{
    std::ifstream file(path);
    std::string line, timestamp, size;
    Calls calls;
    if (!std::getline(file, line))
    {
        throw std::runtime_error("Couldn't read the calls file");
    }
    std::istringstream header(line);
    std::getline(header, calls.ModuleName, '\t');
    std::getline(header, timestamp, '\t');
    std::getline(header, size, '\t');
    calls.Timestamp = std::stoul(timestamp, nullptr, 16);
    calls.ImageSize = std::stoull(size, nullptr, 16);
    while (std::getline(file, line))
    {
        std::istringstream fields(line);
        std::string kind, offset, name, displacement;
        fields >> kind >> offset >> name >> displacement;
        if (kind == "iid")
        {
            calls.InterfaceIds.insert(std::stoull(offset, nullptr, 16));
        }
        else if (kind == "load")
        {
            std::ranges::transform(name, name.begin(), [](char c) { return static_cast<char>(tolower(c)); });
            calls.Loads.emplace(std::stoull(offset, nullptr, 16),
                                Load{ FindRegister(name, architecture), std::stoll(displacement, nullptr, 16) });
        }
    }
    return calls;
}

static std::vector<Image> FindImages(IReplayEngineView const& engine, Calls const& calls)
{
    std::vector<Image> images;
    bool found = false;
    bool otherBuild = false;
    for (ModuleInstance const& instance : ModuleInstances(&engine))
    {
        Module const& module = *instance.pModule;
        uint64_t const base = static_cast<uint64_t>(module.Address);
        std::string const name = FileName(module);
        // The timestamp and the size identify the build, even if the file was renamed
        bool const isTarget = module.Timestamp == calls.Timestamp && module.Size == calls.ImageSize;
        found |= isTarget;
        otherBuild |= !isTarget && _stricmp(name.c_str(), calls.ModuleName.c_str()) == 0;
        images.push_back({ base, base + module.Size, instance.LoadTime, instance.UnloadTime, name, module.Timestamp, isTarget });
    }
    if (!found)
    {
        throw std::runtime_error(otherBuild
            ? "The recording has a different build of " + calls.ModuleName + " than the one in the database"
            : calls.ModuleName + " isn't in the recording");
    }
    return images;
}

static Image const* FindOwner(std::vector<Image> const& images, uint64_t address, SequenceId time)
{
    auto const owner = std::ranges::find_if(images, [&](Image const& image) { return image.Contains(address, time); });
    return owner != images.end() ? &*owner : nullptr;
}

// A call with the parameters (..., REFIID, void**, ...), such as QueryInterface and CoCreateInstance
struct Request
{
    UniqueThreadId Thread;
    uint64_t       ReturnAddress;
    uint64_t       StackPointer;
    uint64_t       Result;  // the void**
};

struct Results
{
    std::mutex                              Lock;
    std::set<std::pair<uint64_t, uint64_t>> Values;
    std::set<std::string>                   Outside;     // the rest of each line in the results file
    std::set<std::string>                   Interfaces;  // the same
    // The first requests, by the offsets of the call and of the interface's ID
    std::map<std::pair<uint64_t, uint64_t>, std::map<Position, Request>> Requests;
};

// One call can ask for the same interface from objects of different classes
static constexpr size_t MaxRequestsPerCall = 8;

// The replay has the memory that each instruction uses, even if the module that it's in wasn't recorded
static std::optional<uint64_t> ReadPointer(IThreadView const& thread, uint64_t address, size_t size)
{
    if (size == sizeof(uint32_t))
    {
        address = static_cast<uint32_t>(address);
    }
    uint64_t value = 0;
    MemoryBuffer const result = thread.QueryMemoryBuffer(GuestAddress{ address }, BufferView{ &value, size });
    if (static_cast<uint64_t>(result.Address) != address || result.Memory.Size != size)
    {
        return std::nullopt;
    }
    return value;
}

static std::string Describe(Image const* image, uint64_t address)
{
    if (!image)
    {
        std::ostringstream text;
        text << std::hex << "-\t0\t" << address;
        return text.str();
    }
    std::ostringstream text;
    text << std::hex << (image->IsTarget ? "*" : image->Name) << '\t' << image->Timestamp << '\t' << address - image->Base;
    return text.str();
}

static Image const* FindTarget(std::vector<Image> const& images, uint64_t address, SequenceId time)
{
    auto const target = std::ranges::find_if(images, [&](Image const& image) { return image.IsTarget && image.Contains(address, time); });
    return target != images.end() ? &*target : nullptr;
}

// The first integer arguments of a function. On x86 and x64, the call instruction already pushed the return address
static std::vector<uint64_t> ReadArguments(IThreadView const& thread, uint16_t architecture)
{
    static constexpr size_t Count = 8;
    std::vector<uint64_t> arguments;
    RegisterContext const context = thread.GetCrossPlatformContext();
    size_t size = sizeof(uint64_t);
    if (architecture == PROCESSOR_ARCHITECTURE_AMD64)
    {
        auto const& registers = reinterpret_cast<AMD64_CONTEXT const&>(context);
        arguments = { registers.Rcx, registers.Rdx, registers.R8, registers.R9 };
    }
    else if (architecture == PROCESSOR_ARCHITECTURE_ARM64)
    {
        auto const& registers = reinterpret_cast<ARM64_CONTEXT const&>(context);
        arguments.assign(registers.X, registers.X + Count);
    }
    else
    {
        size = sizeof(uint32_t);
    }
    uint64_t stack = static_cast<uint64_t>(thread.GetStackPointer());
    if (architecture != PROCESSOR_ARCHITECTURE_ARM64)
    {
        stack += size;
    }
    while (arguments.size() < Count)
    {
        // On x64, the stack also has room for the arguments that are in registers
        std::optional<uint64_t> const value = ReadPointer(thread, stack + arguments.size() * size, size);
        arguments.push_back(value.value_or(0));
    }
    return arguments;
}

static void ReadTrace(IReplayEngineView& engine, Calls const& calls, std::vector<Image> const& images, Results& results)
{
    UniqueCursor cursor{ engine.NewCursor() };
    if (!cursor)
    {
        throw std::runtime_error("Couldn't start replaying the recording");
    }

    auto const [first, last] = std::ranges::minmax_element(calls.Loads, {}, [](auto const& entry) { return entry.first; });
    std::set<uint64_t> bases;
    for (Image const& image : images)
    {
        if (image.IsTarget && bases.insert(image.Base).second)
        {
            cursor->AddMemoryWatchpoint({
                .Address    = GuestAddress{ image.Base + first->first },
                .Size       = last->first - first->first + 1,
                .AccessMask = DataAccessMask::Execute,
            });
        }
    }

    // Runs before each instruction in the range, on several threads at once
    auto onInstruction = [&](ICursorView::MemoryWatchpointResult const&, IThreadView const* thread) -> bool
    {
        uint64_t const address = static_cast<uint64_t>(thread->GetProgramCounter());
        SequenceId const time = thread->GetPosition().Sequence;
        for (Image const& image : images)
        {
            if (!image.IsTarget || !image.Contains(address, time))
            {
                continue;
            }
            uint64_t const offset = address - image.Base;
            auto const found = calls.Loads.find(offset);
            if (found == calls.Loads.end())
            {
                return false;
            }
            Load const& load = found->second;
            RegisterContext const context = thread->GetCrossPlatformContext();
            uint64_t value = 0;
            memcpy(&value, reinterpret_cast<char const*>(&context) + load.Base.Offset, load.Base.Size);

            // Most calls see the same few values over and over
            thread_local std::unordered_map<uint64_t, uint64_t> lastValues;
            auto const [seen, isNew] = lastValues.try_emplace(address, value);
            if (!isNew && seen->second == value)
            {
                return false;
            }
            seen->second = value;

            std::optional<uint64_t> const function = ReadPointer(*thread, value + load.Displacement, load.Base.Size);
            Image const* const table = FindOwner(images, value, time);
            Image const* const code = function ? FindOwner(images, *function, time) : nullptr;
            bool const inTarget = table && table->IsTarget;
            bool const inOther = table && !table->IsTarget;
            // An address that isn't in any module isn't a function, or was generated at runtime
            bool const isOutside = code ? inOther || !code->IsTarget : inOther && !function;

            std::lock_guard const guard(results.Lock);
            if (inTarget)
            {
                results.Values.emplace(offset, value - table->Base);
            }
            if (isOutside)
            {
                std::ostringstream line;
                line << std::hex << offset << '\t' << Describe(table, value) << '\t' << Describe(code, function.value_or(0));
                results.Outside.insert(line.str());
            }
            return false;
        }
        return false;
    };
    cursor->SetMemoryWatchpointCallback(onInstruction);

    uint16_t const architecture = engine.GetSystemInfo().System.ProcessorArchitecture;
    // Runs on each call and return instruction. The return address is null for returns
    auto onCall = [&](GuestAddress, GuestAddress returnAddress, IThreadView const* thread)
    {
        if (static_cast<uint64_t>(returnAddress) == 0)
        {
            return;
        }
        uint64_t const address = static_cast<uint64_t>(thread->GetProgramCounter());
        Position const position = thread->GetPosition();
        Image const* const image = FindTarget(images, address, position.Sequence);
        if (!image)
        {
            return;
        }
        std::vector<uint64_t> const arguments = ReadArguments(*thread, architecture);
        for (size_t i = 0; i + 1 < arguments.size(); ++i)
        {
            uint64_t const id = arguments[i] - image->Base;
            if (arguments[i] < image->Base || !calls.InterfaceIds.contains(id) || arguments[i + 1] < 0x10000)
            {
                continue;
            }
            std::lock_guard const guard(results.Lock);
            auto& requests = results.Requests[{ address - image->Base, id }];
            requests.try_emplace(position, Request{ thread->GetThreadInfo().UniqueId, static_cast<uint64_t>(returnAddress),
                                                    static_cast<uint64_t>(thread->GetStackPointer()), arguments[i + 1] });
            if (requests.size() > MaxRequestsPerCall)
            {
                requests.erase(std::prev(requests.end()));
            }
            break;
        }
    };
    if (!calls.InterfaceIds.empty())
    {
        cursor->SetCallReturnCallback(onCall);
    }

    PositionRange const lifetime = engine.GetLifetime();
    int lastPercent = -1;
    auto onProgress = [&](Position const& position)
    {
        double const total = static_cast<double>(lifetime.Max.Sequence) - static_cast<double>(lifetime.Min.Sequence);
        double const done = static_cast<double>(position.Sequence) - static_cast<double>(lifetime.Min.Sequence);
        int const percent = total > 0 ? static_cast<int>(std::clamp(done / total, 0.0, 1.0) * 100) : 0;
        if (percent != lastPercent)
        {
            lastPercent = percent;
            printf("progress %d\n", percent);
            fflush(stdout);
        }
    };
    cursor->SetReplayProgressCallback(onProgress);

    cursor->SetEventMask(EventMask::MemoryWatchpoint);
    cursor->SetPosition(Position::Min);
    if (cursor->ReplayForward().StopReason == EventType::Error)
    {
        throw std::runtime_error("The replay stopped because of an error in the recording");
    }
}

// Continues until the thread uses the pointer at this address, and returns the pointer. The memory that other modules
// wrote is only in the recording from the moment that recorded code reads it
static std::optional<uint64_t> WaitForRead(ICursor& cursor, UniqueThreadId thread, uint64_t address, size_t size)
{
    static constexpr StepCount Limit{ 10'000'000 };
    std::optional<uint64_t> value;
    auto onAccess = [&](ICursorView::MemoryWatchpointResult const& access, IThreadView const* view) -> bool
    {
        if (access.AccessType == DataAccessType::Read)
        {
            value = ReadPointer(*view, address, size);
        }
        return true;
    };
    MemoryWatchpointData const watchpoint{ GuestAddress{ address }, size, DataAccessMask::ReadWrite, thread };
    cursor.AddMemoryWatchpoint(watchpoint);
    cursor.SetMemoryWatchpointCallback(onAccess);
    cursor.ReplayForward(Limit);
    cursor.RemoveMemoryWatchpoint(watchpoint);
    return value;
}

static void WaitForReturn(ICursor& cursor, Request const& request)
{
    auto onReturn = [&](ICursorView::MemoryWatchpointResult const&, IThreadView const* view) -> bool
    {
        // Otherwise it's a recursive call
        return static_cast<uint64_t>(view->GetStackPointer()) >= request.StackPointer;
    };
    MemoryWatchpointData const watchpoint{ GuestAddress{ request.ReturnAddress }, 1, DataAccessMask::Execute, request.Thread };
    cursor.AddMemoryWatchpoint(watchpoint);
    cursor.SetMemoryWatchpointCallback(onReturn);
    cursor.ReplayForward();
    cursor.RemoveMemoryWatchpoint(watchpoint);
}

// Finds the vtables of the objects that the requests returned
static void ReadInterfaces(IReplayEngineView& engine, std::vector<Image> const& images, Results& results)
{
    size_t const size = engine.GetSystemInfo().System.ProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL ? 4 : 8;
    UniqueCursor cursor{ engine.NewCursor() };
    if (!cursor)
    {
        throw std::runtime_error("Couldn't start replaying the recording");
    }
    cursor->SetEventMask(EventMask::MemoryWatchpoint);
    for (auto const& [ids, requests] : results.Requests)
    {
        for (auto const& [position, request] : requests)
        {
            // Lets Virtuailor cancel
            printf("progress 100\n");
            fflush(stdout);
            cursor->SetPositionOnThread(request.Thread, position);
            WaitForReturn(*cursor, request);
            bool const returned = static_cast<uint64_t>(cursor->GetProgramCounter()) == request.ReturnAddress;
            if (!returned || static_cast<int32_t>(cursor->GetBasicReturnValue()) < 0)
            {
                continue;
            }
            std::optional<uint64_t> const object = WaitForRead(*cursor, request.Thread, request.Result, size);
            if (!object || *object == 0)
            {
                continue;
            }
            std::optional<uint64_t> const vtable = WaitForRead(*cursor, request.Thread, *object, size);
            if (vtable && *vtable != 0)
            {
                std::ostringstream line;
                line << std::hex << ids.second << '\t'
                     << Describe(FindOwner(images, *vtable, cursor->GetPosition().Sequence), *vtable);
                results.Interfaces.insert(line.str());
            }
        }
    }
}

int wmain(int argc, wchar_t const* const argv[])
{
    if (argc != 4)
    {
        fprintf(stderr, "Usage: VirtuailorTrace.exe <recording.run> <calls file> <results file>\n");
        return 2;
    }
    try
    {
        auto [engine, error] = MakeReplayEngine();
        if (error != 0 || !engine)
        {
            throw std::runtime_error("Couldn't start the replay engine, TTDReplay.dll might be too old");
        }
        if (!engine->Initialize(argv[1]))
        {
            throw std::runtime_error("Couldn't open the recording");
        }
        Calls const calls = ReadCalls(argv[2], engine->GetSystemInfo().System.ProcessorArchitecture);
        std::vector<Image> const images = FindImages(*engine, calls);
        Results results;
        if (!calls.Loads.empty())
        {
            ReadTrace(*engine, calls, images, results);
            ReadInterfaces(*engine, images, results);
        }

        std::ofstream file(argv[3], std::ios::trunc);
        file << std::hex;
        for (auto const& [offset, value] : results.Values)
        {
            file << "value\t" << offset << '\t' << value << '\n';
        }
        for (std::string const& line : results.Outside)
        {
            file << "outside\t" << line << '\n';
        }
        for (std::string const& line : results.Interfaces)
        {
            file << "interface\t" << line << '\n';
        }
        file.close();
        if (!file)
        {
            throw std::runtime_error("Couldn't write the results file");
        }
    }
    catch (std::exception const& e)
    {
        fprintf(stderr, "%s\n", e.what());
        return 1;
    }
    return 0;
}
