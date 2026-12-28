// A small program with virtual calls, to record and check VirtuailorTrace with
#include <cstdio>
#include <cstdlib>

#include <Windows.h>
#include <ShObjIdl.h>

#include "library.h"

struct Animal
{
    virtual ~Animal() {}
    virtual int Legs() = 0;
    virtual int Speak(int times) = 0;
};

struct Dog : Animal
{
    int Legs() override { return 4; }
    int Speak(int times) override { printf("woof %d\n", times); return times; }
};

struct Bird : Animal
{
    int Legs() override { return 2; }
    int Speak(int times) override { printf("tweet %d\n", times); return times + 1; }
};

struct NeverUsed : Animal
{
    int Legs() override { return 100; }
    int Speak(int times) override { printf("... %d\n", times); return 0; }
};

__declspec(noinline) Animal* Create(int kind)
{
    switch (kind)
    {
    case 0: return new Dog;
    case 1: return new Bird;
    default: return new NeverUsed;
    }
}

// Reaches both classes from the same call
__declspec(noinline) int SpeakTwice(Animal* animal)
{
    return animal->Speak(1) + animal->Speak(2);
}

// A virtual tail call
__declspec(noinline) int CountLegs(Animal* animal)
{
    return animal->Legs();
}

// An object from another DLL
__declspec(noinline) int PlayWithPet(Pet* pet)
{
    return pet->Play(5) + 1;
}

// A COM object from one of Windows' DLLs
__declspec(noinline) HRESULT UseComObject(IShellLinkW* link)
{
    return link->SetHotkey(0x41) + 1;
}

// A COM object of this program that another thread owns, so the call goes through a proxy
__declspec(noinline) HRESULT UseComProxy(IPersist* object, CLSID* id)
{
    return object->GetClassID(id) + 1;
}

struct ComObject : IPersist
{
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** object) override
    {
        bool const isKnown = id == __uuidof(IUnknown) || id == __uuidof(IPersist);
        *object = isKnown ? this : nullptr;
        return isKnown ? S_OK : E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return 2; }
    ULONG STDMETHODCALLTYPE Release() override { return 1; }
    HRESULT STDMETHODCALLTYPE GetClassID(CLSID* id) override { *id = __uuidof(ShellLink); return S_OK; }
};

struct Apartment
{
    IStream* Stream;
    HANDLE   Ready;
};

static DWORD WINAPI RunApartment(void* parameter)
{
    static ComObject object;
    Apartment* const apartment = static_cast<Apartment*>(parameter);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    CoMarshalInterThreadInterfaceInStream(__uuidof(IPersist), &object, &apartment->Stream);
    SetEvent(apartment->Ready);
    MSG message;
    while (GetMessageW(&message, nullptr, 0, 0) > 0)
    {
        DispatchMessageW(&message);
    }
    return 0;
}

// A table of functions on the heap, like the vtables that COM creates at runtime
struct Table
{
    void* Unused;
    DWORD(WINAPI* Function)();
};

__declspec(noinline) DWORD UseHeapTable(Table* const* object)
{
    return (*object)->Function() + 1;
}

static void UseOtherModules()
{
    printf("%d\n", PlayWithPet(CreatePet()));

    IShellLinkW* link = nullptr;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    HRESULT result = CoCreateInstance(__uuidof(ShellLink), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link));
    printf("%08lx\n", FAILED(result) ? result : UseComObject(link));
    CoUninitialize();

    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    Apartment apartment{ nullptr, CreateEventW(nullptr, TRUE, FALSE, nullptr) };
    CreateThread(nullptr, 0, RunApartment, &apartment, 0, nullptr);
    WaitForSingleObject(apartment.Ready, INFINITE);
    IPersist* proxy = nullptr;
    CLSID id;
    result = CoGetInterfaceAndReleaseStream(apartment.Stream, IID_PPV_ARGS(&proxy));
    printf("%08lx\n", FAILED(result) ? result : UseComProxy(proxy, &id));

    Table* table = new Table{ nullptr, reinterpret_cast<DWORD(WINAPI*)()>(
        GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "GetCurrentProcessId")) };
    printf("%lu\n", UseHeapTable(&table));
}

int main(int argc, char**)
{
    int sum = 0;
    for (int i = 0; i < 20; ++i)
    {
        Animal* animal = Create(i % 2 + (argc - 1) * 2);
        sum += SpeakTwice(animal) + CountLegs(animal);
        delete animal;
    }
    printf("%d\n", sum);
    UseOtherModules();
    fflush(stdout);
    return 0;
}
