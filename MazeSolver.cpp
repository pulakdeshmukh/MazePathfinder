// ============================================================
// Project 8: Maze Solver (AI Search Algorithms)
// OOP: Maze, Cell, Solver, PathVisualizer classes
// DSA: BFS (shortest path), DFS (any path), A* (heuristic)
//      Stack (DFS), Queue (BFS), Priority Queue (A*)
// Domain: AI Search Algorithms
// ============================================================

#include <iostream>
#include <vector>
#include <queue>
#include <stack>
#include <map>
#include <cmath>
#include <algorithm>
#include <iomanip>
#include <string>
#include <functional>
using namespace std;

// ---------- Cell ----------
struct Cell {
    int row, col;
    Cell(int r = 0, int c = 0) : row(r), col(c) {}
    bool operator==(const Cell& o) const { return row == o.row && col == o.col; }
    bool operator!=(const Cell& o) const { return !(*this == o); }
    bool operator<(const Cell& o) const {
        return row != o.row ? row < o.row : col < o.col;
    }
};

// ---------- Maze ----------
class Maze {
private:
    vector<vector<char>> grid;
    int rows, cols;

public:
    Cell start, end;

    Maze(const vector<string>& layout) {
        rows = layout.size();
        cols = layout[0].size();
        grid.resize(rows, vector<char>(cols));
        for (int r = 0; r < rows; r++)
            for (int c = 0; c < cols; c++) {
                grid[r][c] = layout[r][c];
                if (layout[r][c] == 'S') start = {r, c};
                if (layout[r][c] == 'E') end   = {r, c};
            }
    }

    bool isValid(int r, int c) const {
        return r >= 0 && r < rows && c >= 0 && c < cols;
    }

    bool isWalkable(int r, int c) const {
        return isValid(r, c) && grid[r][c] != '#';
    }

    char get(int r, int c) const { return grid[r][c]; }
    int getRows() const { return rows; }
    int getCols() const { return cols; }

    void print(const vector<Cell>& path = {}, const string& algo = "") const {
        // Mark path on a copy
        vector<vector<char>> display = grid;
        for (auto& cell : path)
            if (display[cell.row][cell.col] == ' ' || display[cell.row][cell.col] == '.')
                display[cell.row][cell.col] = '*';

        if (!algo.empty()) cout << "\n[" << algo << " Solution]\n";
        cout << "  +" << string(cols * 2 - 1, '-') << "+\n";
        for (int r = 0; r < rows; r++) {
            cout << "  |";
            for (int c = 0; c < cols; c++) {
                char ch = display[r][c];
                if (ch == '#') cout << "##";
                else if (ch == 'S') cout << " S";
                else if (ch == 'E') cout << " E";
                else if (ch == '*') cout << " *";
                else cout << "  ";
            }
            cout << "|\n";
        }
        cout << "  +" << string(cols * 2 - 1, '-') << "+\n";
    }
};

// ---------- Search Result ----------
struct SearchResult {
    bool found;
    vector<Cell> path;
    int nodesExplored;
    string algorithm;

    SearchResult(string algo) : found(false), nodesExplored(0), algorithm(algo) {}
};

// ---------- Maze Solver ----------
class MazeSolver {
private:
    static const int dr[];
    static const int dc[];

    // Reconstruct path from parent map
    static vector<Cell> reconstructPath(map<Cell, Cell>& parent,
                                         Cell start, Cell end) {
        vector<Cell> path;
        Cell cur = end;
        while (cur != start) {
            path.push_back(cur);
            cur = parent[cur];
        }
        path.push_back(start);
        reverse(path.begin(), path.end());
        return path;
    }

public:
    // ---- BFS (Breadth-First Search) - Shortest Path ----
    static SearchResult BFS(const Maze& maze) {
        SearchResult result("BFS (Shortest Path)");
        map<Cell, Cell> parent;
        map<Cell, bool> visited;
        queue<Cell> q;

        q.push(maze.start);
        visited[maze.start] = true;
        parent[maze.start] = maze.start;

        while (!q.empty()) {
            Cell cur = q.front(); q.pop();
            result.nodesExplored++;

            if (cur == maze.end) {
                result.found = true;
                result.path = reconstructPath(parent, maze.start, maze.end);
                return result;
            }

            for (int d = 0; d < 4; d++) {
                Cell next(cur.row + dr[d], cur.col + dc[d]);
                if (maze.isWalkable(next.row, next.col) && !visited[next]) {
                    visited[next] = true;
                    parent[next] = cur;
                    q.push(next);
                }
            }
        }
        return result;
    }

    // ---- DFS (Depth-First Search) - Any Path ----
    static SearchResult DFS(const Maze& maze) {
        SearchResult result("DFS (Any Path)");
        map<Cell, Cell> parent;
        map<Cell, bool> visited;
        stack<Cell> s;

        s.push(maze.start);
        parent[maze.start] = maze.start;

        while (!s.empty()) {
            Cell cur = s.top(); s.pop();
            result.nodesExplored++;

            if (visited[cur]) continue;
            visited[cur] = true;

            if (cur == maze.end) {
                result.found = true;
                result.path = reconstructPath(parent, maze.start, maze.end);
                return result;
            }

            for (int d = 0; d < 4; d++) {
                Cell next(cur.row + dr[d], cur.col + dc[d]);
                if (maze.isWalkable(next.row, next.col) && !visited[next]) {
                    s.push(next);
                    if (parent.find(next) == parent.end())
                        parent[next] = cur;
                }
            }
        }
        return result;
    }

    // ---- A* Search - Heuristic (Manhattan distance) ----
    static SearchResult AStar(const Maze& maze) {
        SearchResult result("A* (Heuristic Search)");

        auto heuristic = [&](Cell a, Cell b) {
            return abs(a.row - b.row) + abs(a.col - b.col);
        };

        map<Cell, int> gCost;
        map<Cell, Cell> parent;

        using State = pair<int, Cell>; // (fCost, cell)
        priority_queue<State, vector<State>, greater<State>> openSet;

        gCost[maze.start] = 0;
        int h = heuristic(maze.start, maze.end);
        openSet.push({h, maze.start});
        parent[maze.start] = maze.start;

        while (!openSet.empty()) {
            auto [f, cur] = openSet.top(); openSet.pop();
            result.nodesExplored++;

            if (cur == maze.end) {
                result.found = true;
                result.path = reconstructPath(parent, maze.start, maze.end);
                return result;
            }

            for (int d = 0; d < 4; d++) {
                Cell next(cur.row + dr[d], cur.col + dc[d]);
                if (!maze.isWalkable(next.row, next.col)) continue;

                int tentativeG = gCost[cur] + 1;
                if (gCost.find(next) == gCost.end() || tentativeG < gCost[next]) {
                    gCost[next] = tentativeG;
                    parent[next] = cur;
                    int fCost = tentativeG + heuristic(next, maze.end);
                    openSet.push({fCost, next});
                }
            }
        }
        return result;
    }

    static void printResult(const SearchResult& r, const Maze& maze) {
        cout << "\n=== " << r.algorithm << " ===\n";
        if (!r.found) {
            cout << "  No path found!\n";
            return;
        }
        cout << "  Path Length   : " << r.path.size() << " cells\n";
        cout << "  Nodes Explored: " << r.nodesExplored << "\n";
        cout << "  Path (row,col): ";
        for (int i = 0; i < (int)r.path.size(); i++) {
            if (i && i % 8 == 0) cout << "\n               ";
            cout << "(" << r.path[i].row << "," << r.path[i].col << ")";
            if (i < (int)r.path.size()-1) cout << " -> ";
        }
        cout << "\n";
        maze.print(r.path, r.algorithm);
    }
};

const int MazeSolver::dr[] = {-1, 1, 0, 0}; // up, down, left, right
const int MazeSolver::dc[] = {0, 0, -1, 1};

// ---------- Maze Generator ----------
class MazeGenerator {
public:
    // Simple predefined mazes for demo
    static Maze simple() {
        return Maze({
            "##########",
            "#S  #    #",
            "## ## ## #",
            "#     #  #",
            "# ### # ##",
            "#   #   E#",
            "##########"
        });
    }

    static Maze complex() {
        return Maze({
            "####################",
            "#S   ##    #   ##  #",
            "## # ## ## # #  # ##",
            "#  #    #  # ## #  #",
            "# ### ### ##   ## ##",
            "#     #   # ##    ##",
            "### ### ###  # ## ##",
            "#   #   # ## # #   #",
            "# # # # #    # # # #",
            "#   #   # ## # # #E#",
            "####################"
        });
    }

    static Maze twoPath() {
        // Maze with two possible paths (BFS finds shortest, DFS may find longer)
        return Maze({
            "#############",
            "#S          #",
            "########## ##",
            "#          E#",
            "#############"
        });
    }
};

// ---------- Main ----------
int main() {
    cout << "========================================\n";
    cout << "   Maze Solver: BFS | DFS | A* Search\n";
    cout << "========================================\n";

    // ---- Maze 1: Simple ----
    cout << "\n--- MAZE 1: Simple ---\n";
    Maze m1 = MazeGenerator::simple();
    cout << "\n[Maze Layout]\n";
    m1.print();
    cout << "  Start: (" << m1.start.row << "," << m1.start.col << ")"
         << "  End: (" << m1.end.row << "," << m1.end.col << ")\n";

    auto r1bfs = MazeSolver::BFS(m1);
    auto r1dfs = MazeSolver::DFS(m1);
    auto r1ast = MazeSolver::AStar(m1);

    MazeSolver::printResult(r1bfs, m1);
    MazeSolver::printResult(r1dfs, m1);
    MazeSolver::printResult(r1ast, m1);

    // ---- Maze 2: Two paths (compare BFS vs DFS) ----
    cout << "\n\n--- MAZE 2: Two-Path Maze ---\n";
    Maze m2 = MazeGenerator::twoPath();
    cout << "\n[Maze Layout]\n";
    m2.print();

    auto r2bfs = MazeSolver::BFS(m2);
    auto r2dfs = MazeSolver::DFS(m2);
    auto r2ast = MazeSolver::AStar(m2);

    MazeSolver::printResult(r2bfs, m2);
    MazeSolver::printResult(r2dfs, m2);
    MazeSolver::printResult(r2ast, m2);

    // ---- Maze 3: Complex ----
    cout << "\n\n--- MAZE 3: Complex Maze ---\n";
    Maze m3 = MazeGenerator::complex();
    cout << "\n[Maze Layout]\n";
    m3.print();

    auto r3bfs = MazeSolver::BFS(m3);
    auto r3dfs = MazeSolver::DFS(m3);
    auto r3ast = MazeSolver::AStar(m3);

    MazeSolver::printResult(r3bfs, m3);
    MazeSolver::printResult(r3dfs, m3);
    MazeSolver::printResult(r3ast, m3);

    // ---- Summary Comparison ----
    cout << "\n========================================\n";
    cout << "         ALGORITHM COMPARISON\n";
    cout << "========================================\n";
    cout << setw(10) << "Maze" << setw(8) << "Algo"
         << setw(10) << "PathLen" << setw(12) << "Explored\n";
    cout << string(42, '-') << "\n";

    auto printRow = [](const string& maze, const SearchResult& r) {
        cout << setw(10) << maze
             << setw(8) << r.algorithm.substr(0,3)
             << setw(10) << (r.found ? to_string((int)r.path.size()) : "N/A")
             << setw(12) << r.nodesExplored << "\n";
    };

    printRow("Simple", r1bfs); printRow("Simple", r1dfs); printRow("Simple", r1ast);
    cout << string(42, '-') << "\n";
    printRow("TwoPath", r2bfs); printRow("TwoPath", r2dfs); printRow("TwoPath", r2ast);
    cout << string(42, '-') << "\n";
    printRow("Complex", r3bfs); printRow("Complex", r3dfs); printRow("Complex", r3ast);

    cout << "\n  KEY INSIGHT:\n";
    cout << "  BFS: Guaranteed shortest path | explores more nodes\n";
    cout << "  DFS: Fast but not optimal    | may miss shorter paths\n";
    cout << "  A*:  Optimal + efficient     | heuristic guides search\n";

    return 0;
}