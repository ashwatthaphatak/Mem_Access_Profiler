#include <iostream>
#include <vector>
#include <chrono>
#include <random>
#include <unistd.h>

using namespace std;

int main() {
    const size_t N = 200 * 1024 * 1024; // ~200 MB array
    cout << "Allocating " << N * sizeof(int) / (1024.0 * 1024.0) << " MB..." << endl;

    vector<int> data(N, 1);
    cout << "Touching pages sequentially..." << endl;

    // Sequential access — should cause minor faults at first touch
    auto start = chrono::high_resolution_clock::now();
    for (size_t i = 0; i < N; i++) data[i]++;
    auto end = chrono::high_resolution_clock::now();
    cout << "Sequential pass done in "
         << chrono::duration<double>(end - start).count() << " s" << endl;

    // Random access — more TLB & cache misses
    cout << "Touching pages randomly..." << endl;
    mt19937 rng(42);
    uniform_int_distribution<size_t> dist(0, N - 1);

    start = chrono::high_resolution_clock::now();
    for (size_t i = 0; i < N; i++) data[dist(rng)]++;
    end = chrono::high_resolution_clock::now();
    cout << "Random pass done in "
         << chrono::duration<double>(end - start).count() << " s" << endl;

    // Simulate heap churn
    cout << "Allocating & freeing small chunks..." << endl;
    start = chrono::high_resolution_clock::now();
    for (int i = 0; i < 100000; i++) {
        int *arr = new int[1000];
        arr[0] = i;
        delete[] arr;
    }
    end = chrono::high_resolution_clock::now();
    cout << "Heap churn done in "
         << chrono::duration<double>(end - start).count() << " s" << endl;

    cout << "Sleeping to observe memory residency (PID = " << getpid() << ")..." << endl;
    sleep(100);
    cout << "Done." << endl;
    return 0;
}