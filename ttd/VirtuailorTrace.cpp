// Reads the values that Virtuailor needs from a Time Travel Debugging recording (.run).
//
//     VirtuailorTrace.exe <recording.run> <calls file> <results file>
//
// The calls file is written by TraceImport.py. Its first line describes the binary, and each of the others
// is an instruction to look at and the register to read just before it runs (all numbers are hexadecimal):
//     <file name> \t <PE timestamp> \t <image size>
//     <offset in the image> \t <register>
//
// Each line of the results file is one of:
//     value \t <offset in the image> \t <register's value, as an offset in the same image>
//     other \t <offset in the image> \t <file name of another module that the value points into>
// Values that aren't inside any module are never vtables, and are left out.
//
// Progress is printed as "progress <percent>" lines, and errors go to stderr.

#include <TTD/IReplayEngineStl.h>
#include <TTD/IReplayEngineRegisters.h>

#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

using namespace TTD;
using namespace TTD::Replay;

struct Register
{
    size_t Offset;
    size_t Size;
};

struct Image
{
    uint64_t    Base;
    uint64_t    End;
    SequenceId  Load;
    SequenceId  Unload;
    std::string Name;
    bool        IsTarget;

    bool Contains(uint64_t address, SequenceId time) const
    {
        return address >= Base && address < End && time >= Load && time <= Unload;
    }
};

struct Calls
{
    std::string                            ModuleName;
    uint32_t                               Timestamp;
    uint64_t                               ImageSize;
    std::unordered_map<uint64_t, Register> Registers;  // by the instruction's offset in the image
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
        std::string offset, name;
        fields >> offset >> name;
        if (!name.empty())
        {
            std::ranges::transform(name, name.begin(), [](char c) { return static_cast<char>(tolower(c)); });
            calls.Registers.emplace(std::stoull(offset, nullptr, 16), FindRegister(name, architecture));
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
        images.push_back({ base, base + module.Size, instance.LoadTime, instance.UnloadTime, name, isTarget });
    }
    if (!found)
    {
        throw std::runtime_error(otherBuild
            ? "The recording has a different build of " + calls.ModuleName + " than the one in the database"
            : calls.ModuleName + " isn't in the recording");
    }
    return images;
}

struct Results
{
    std::mutex                                 Lock;
    std::set<std::pair<uint64_t, uint64_t>>    Values;
    std::set<std::pair<uint64_t, std::string>> OtherModules;
};

static void ReadTrace(IReplayEngineView& engine, Calls const& calls, std::vector<Image> const& images, Results& results)
{
    UniqueCursor cursor{ engine.NewCursor() };
    if (!cursor)
    {
        throw std::runtime_error("Couldn't start replaying the recording");
    }

    auto const [first, last] = std::ranges::minmax_element(calls.Registers, {}, [](auto const& entry) { return entry.first; });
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
            auto const found = calls.Registers.find(offset);
            if (found == calls.Registers.end())
            {
                return false;
            }
            RegisterContext const context = thread->GetCrossPlatformContext();
            uint64_t value = 0;
            memcpy(&value, reinterpret_cast<char const*>(&context) + found->second.Offset, found->second.Size);

            // Most calls see the same few values over and over
            thread_local std::unordered_map<uint64_t, uint64_t> lastValues;
            auto const [seen, isNew] = lastValues.try_emplace(address, value);
            if (!isNew && seen->second == value)
            {
                return false;
            }
            seen->second = value;

            auto const owner = std::ranges::find_if(images, [&](Image const& other) { return other.Contains(value, time); });
            if (owner != images.end())
            {
                std::lock_guard const guard(results.Lock);
                if (owner->IsTarget)
                {
                    results.Values.emplace(offset, value - owner->Base);
                }
                else
                {
                    results.OtherModules.emplace(offset, owner->Name);
                }
            }
            return false;
        }
        return false;
    };
    cursor->SetMemoryWatchpointCallback(onInstruction);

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
        if (!calls.Registers.empty())
        {
            ReadTrace(*engine, calls, images, results);
        }

        std::ofstream file(argv[3], std::ios::trunc);
        file << std::hex;
        for (auto const& [offset, value] : results.Values)
        {
            file << "value\t" << offset << '\t' << value << '\n';
        }
        for (auto const& [offset, name] : results.OtherModules)
        {
            file << "other\t" << offset << '\t' << name << '\n';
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
