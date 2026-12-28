// A DLL with a class that target.cpp uses, so the vtable and the functions are in another module
#include "library.h"

struct Cat : Pet
{
    int Feed(int amount) override { return amount * 3; }
    int Play(int minutes) override { return minutes + 7; }
};

Pet* CreatePet()
{
    static Cat cat;
    return &cat;
}
