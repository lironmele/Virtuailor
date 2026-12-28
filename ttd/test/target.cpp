// A small program with virtual calls, to record and check VirtuailorTrace with
#include <cstdio>
#include <cstdlib>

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
    return 0;
}
