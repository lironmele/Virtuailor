#pragma once

struct Pet
{
    virtual int Feed(int amount) = 0;
    virtual int Play(int minutes) = 0;
};

extern "C" Pet* CreatePet();
