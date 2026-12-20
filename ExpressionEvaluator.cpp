// ============================================================
// Project 9: Expression Evaluator
// OOP: Tokenizer, Parser, Evaluator, ExpressionTree classes
// DSA: Stack (infix -> postfix -> evaluation), expression tree
// Domain: Core DSA / Compiler Design
// ============================================================

#include <iostream>
#include <string>
#include <vector>
#include <stack>
#include <map>
#include <cmath>
#include <sstream>
#include <iomanip>
#include <stdexcept>
using namespace std;

// ---------- Token Types ----------
enum class TokenType {
    NUMBER, OPERATOR, LPAREN, RPAREN, FUNCTION, VARIABLE, END
};

struct Token {
    TokenType type;
    double numVal;
    char op;
    string name;

    Token(TokenType t, double v) : type(t), numVal(v), op(0) {}
    Token(TokenType t, char o) : type(t), numVal(0), op(o) {}
    Token(TokenType t, const string& n) : type(t), numVal(0), op(0), name(n) {}
    Token() : type(TokenType::END), numVal(0), op(0) {}
};

// ---------- Tokenizer ----------
class Tokenizer {
private:
    string expr;
    int pos;

    void skipSpaces() { while (pos < (int)expr.size() && expr[pos] == ' ') pos++; }

public:
    Tokenizer(const string& e) : expr(e), pos(0) {}

    vector<Token> tokenize() {
        vector<Token> tokens;
        while (pos < (int)expr.size()) {
            skipSpaces();
            if (pos >= (int)expr.size()) break;

            char c = expr[pos];

            // Number
            if (isdigit(c) || (c == '.' && isdigit(expr[pos+1]))) {
                double val = 0.0;
                string num = "";
                while (pos < (int)expr.size() && (isdigit(expr[pos]) || expr[pos] == '.'))
                    num += expr[pos++];
                val = stod(num);
                tokens.push_back({TokenType::NUMBER, val});
            }
            // Negative number or minus
            else if (c == '-' && (tokens.empty() ||
                     tokens.back().type == TokenType::OPERATOR ||
                     tokens.back().type == TokenType::LPAREN)) {
                pos++;
                if (pos < (int)expr.size() && isdigit(expr[pos])) {
                    string num = "-";
                    while (pos < (int)expr.size() && (isdigit(expr[pos]) || expr[pos] == '.'))
                        num += expr[pos++];
                    tokens.push_back({TokenType::NUMBER, stod(num)});
                } else {
                    tokens.push_back({TokenType::OPERATOR, '-'});
                }
            }
            // Function / variable
            else if (isalpha(c)) {
                string name = "";
                while (pos < (int)expr.size() && (isalpha(expr[pos]) || isdigit(expr[pos])))
                    name += expr[pos++];
                // Known functions
                if (name == "sin" || name == "cos" || name == "tan" ||
                    name == "sqrt" || name == "log" || name == "abs" ||
                    name == "exp" || name == "ceil" || name == "floor")
                    tokens.push_back({TokenType::FUNCTION, name});
                else
                    tokens.push_back({TokenType::VARIABLE, name});
            }
            // Operators
            else if (c == '+' || c == '-' || c == '*' || c == '/' ||
                     c == '%' || c == '^') {
                tokens.push_back({TokenType::OPERATOR, c});
                pos++;
            }
            else if (c == '(') { tokens.push_back({TokenType::LPAREN, '('}); pos++; }
            else if (c == ')') { tokens.push_back({TokenType::RPAREN, ')'}); pos++; }
            else pos++;
        }
        return tokens;
    }
};

// ---------- Shunting-Yard (Infix -> Postfix) ----------
class ShuntingYard {
private:
    map<char, int> precedence = {{'+',1},{'-',1},{'*',2},{'/',2},{'%',2},{'^',3}};
    map<char, bool> rightAssoc = {{'^', true}};

    int prec(char op) {
        auto it = precedence.find(op);
        return it != precedence.end() ? it->second : 0;
    }

    bool isRightAssoc(char op) {
        auto it = rightAssoc.find(op);
        return it != rightAssoc.end() && it->second;
    }

public:
    vector<Token> convert(const vector<Token>& infix) {
        vector<Token> output;
        stack<Token> opStack;

        for (auto& token : infix) {
            if (token.type == TokenType::NUMBER || token.type == TokenType::VARIABLE) {
                output.push_back(token);
            }
            else if (token.type == TokenType::FUNCTION) {
                opStack.push(token);
            }
            else if (token.type == TokenType::OPERATOR) {
                while (!opStack.empty() &&
                       opStack.top().type == TokenType::OPERATOR &&
                       ((prec(opStack.top().op) > prec(token.op)) ||
                        (prec(opStack.top().op) == prec(token.op) && !isRightAssoc(token.op)))) {
                    output.push_back(opStack.top()); opStack.pop();
                }
                opStack.push(token);
            }
            else if (token.type == TokenType::LPAREN) {
                opStack.push(token);
            }
            else if (token.type == TokenType::RPAREN) {
                while (!opStack.empty() && opStack.top().type != TokenType::LPAREN) {
                    output.push_back(opStack.top()); opStack.pop();
                }
                if (!opStack.empty()) opStack.pop(); // pop '('
                if (!opStack.empty() && opStack.top().type == TokenType::FUNCTION) {
                    output.push_back(opStack.top()); opStack.pop();
                }
            }
        }
        while (!opStack.empty()) {
            output.push_back(opStack.top()); opStack.pop();
        }
        return output;
    }

    void print(const vector<Token>& postfix) const {
        cout << "  Postfix: ";
        for (auto& t : postfix) {
            if (t.type == TokenType::NUMBER) {
                if (t.numVal == (int)t.numVal) cout << (int)t.numVal << " ";
                else cout << t.numVal << " ";
            }
            else if (t.type == TokenType::OPERATOR) cout << t.op << " ";
            else if (t.type == TokenType::FUNCTION) cout << t.name << " ";
            else if (t.type == TokenType::VARIABLE) cout << t.name << " ";
        }
        cout << "\n";
    }
};

// ---------- Evaluator ----------
class Evaluator {
private:
    map<string, double> variables;

    double applyOp(char op, double a, double b) {
        switch (op) {
            case '+': return a + b;
            case '-': return a - b;
            case '*': return a * b;
            case '/':
                if (b == 0) throw runtime_error("Division by zero");
                return a / b;
            case '%':
                if (b == 0) throw runtime_error("Modulo by zero");
                return fmod(a, b);
            case '^': return pow(a, b);
        }
        throw runtime_error("Unknown operator");
    }

    double applyFunc(const string& fn, double x) {
        if (fn == "sin")   return sin(x);
        if (fn == "cos")   return cos(x);
        if (fn == "tan")   return tan(x);
        if (fn == "sqrt") { if (x < 0) throw runtime_error("sqrt of negative"); return sqrt(x); }
        if (fn == "log")  { if (x <= 0) throw runtime_error("log of non-positive"); return log(x); }
        if (fn == "abs")   return fabs(x);
        if (fn == "exp")   return exp(x);
        if (fn == "ceil")  return ceil(x);
        if (fn == "floor") return floor(x);
        throw runtime_error("Unknown function: " + fn);
    }

public:
    void setVariable(const string& name, double val) { variables[name] = val; }

    double evaluate(const vector<Token>& postfix) {
        stack<double> s;

        for (auto& t : postfix) {
            if (t.type == TokenType::NUMBER) {
                s.push(t.numVal);
            }
            else if (t.type == TokenType::VARIABLE) {
                auto it = variables.find(t.name);
                if (it == variables.end())
                    throw runtime_error("Undefined variable: " + t.name);
                s.push(it->second);
            }
            else if (t.type == TokenType::OPERATOR) {
                if (s.size() < 2) throw runtime_error("Invalid expression");
                double b = s.top(); s.pop();
                double a = s.top(); s.pop();
                s.push(applyOp(t.op, a, b));
            }
            else if (t.type == TokenType::FUNCTION) {
                if (s.empty()) throw runtime_error("Invalid function call");
                double x = s.top(); s.pop();
                s.push(applyFunc(t.name, x));
            }
        }
        if (s.size() != 1) throw runtime_error("Invalid expression");
        return s.top();
    }
};

// ---------- Expression Engine ----------
class ExpressionEngine {
private:
    Evaluator evaluator;
    ShuntingYard shunter;

public:
    void setVar(const string& name, double val) {
        evaluator.setVariable(name, val);
        cout << "  Variable: " << name << " = " << val << "\n";
    }

    void eval(const string& expr, bool verbose = true) {
        cout << "\n  Expression: " << expr << "\n";
        try {
            Tokenizer tok(expr);
            auto tokens = tok.tokenize();
            auto postfix = shunter.convert(tokens);
            if (verbose) shunter.print(postfix);
            double result = evaluator.evaluate(postfix);
            cout << fixed << setprecision(6);
            cout << "  Result    : " << result;
            if (result == (long long)result)
                cout << " (= " << (long long)result << ")";
            cout << "\n";
        } catch (const exception& e) {
            cout << "  Error: " << e.what() << "\n";
        }
    }
};

// ---------- Main ----------
int main() {
    cout << "========================================\n";
    cout << "   Expression Evaluator (Infix->Postfix)\n";
    cout << "========================================\n\n";

    ExpressionEngine engine;

    cout << "--- Basic Arithmetic ---\n";
    engine.eval("3 + 4 * 2");
    engine.eval("(3 + 4) * 2");
    engine.eval("10 / 2 - 3");
    engine.eval("2 ^ 10");
    engine.eval("17 % 5");

    cout << "\n--- Operator Precedence Tests ---\n";
    engine.eval("2 + 3 * 4 - 1");            // 2+12-1 = 13
    engine.eval("(2 + 3) * (4 - 1)");        // 5*3 = 15
    engine.eval("2 ^ 3 ^ 2");                // right-assoc: 2^(3^2) = 2^9 = 512
    engine.eval("100 / 10 / 2");             // left-assoc: (100/10)/2 = 5

    cout << "\n--- Math Functions ---\n";
    engine.eval("sqrt(144)");
    engine.eval("sin(0)");
    engine.eval("cos(0)");
    engine.eval("log(2.718281828)");
    engine.eval("abs(-42)");
    engine.eval("ceil(3.14)");
    engine.eval("floor(3.99)");
    engine.eval("sqrt(2) * sqrt(2)");

    cout << "\n--- Variables ---\n";
    engine.setVar("x", 5.0);
    engine.setVar("y", 3.0);
    engine.setVar("pi", 3.14159265358979);
    engine.eval("x + y * 2");
    engine.eval("x ^ 2 + y ^ 2");
    engine.eval("sqrt(x ^ 2 + y ^ 2)");     // Euclidean distance
    engine.eval("2 * pi * 5");               // circumference r=5

    cout << "\n--- Complex Expressions ---\n";
    engine.setVar("a", 1.0);
    engine.setVar("b", -5.0);
    engine.setVar("c", 6.0);
    engine.eval("(-b + sqrt(b ^ 2 - 4 * a * c)) / (2 * a)");  // quadratic formula root1
    engine.eval("(-b - sqrt(b ^ 2 - 4 * a * c)) / (2 * a)");  // quadratic formula root2

    cout << "\n--- Error Handling ---\n";
    engine.eval("10 / 0");
    engine.eval("sqrt(-1)");
    engine.eval("log(-5)");

    // Interactive mode
    cout << "\n========================================\n";
    cout << "         Interactive Calculator\n";
    cout << "  (type 'quit' to exit)\n";
    cout << "========================================\n";
    string input;
    while (true) {
        cout << "\n  > ";
        getline(cin, input);
        if (input == "quit" || input == "exit" || input == "q") break;
        if (input.empty()) continue;
        engine.eval(input, true);
    }
    cout << "  Goodbye!\n";

    return 0;
}