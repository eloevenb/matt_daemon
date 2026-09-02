#include "Client_console.hpp"
#include "Command_handler.hpp"
#include <sys/ioctl.h>
#include <unistd.h>

static const std::string welcome_message = "_______    _______  _____  ___            __       _______  __   ___  \n\
|   _  \\  /\"     \"|(\"   \\|  \\          /\"\"\\     /\"     \"||/| /  \\ \n\
(. |_)  :)(: ______)|.\\   \\    |        /    \\   (: ______)(: |/   /  \n\
|:     \\/  \\/    |  |: \\.   \\\\  |       /' /\\  \\   \\/    |  |    __/  \n\
(|  _  \\\\  // ___)_ |.  \\    \\. |      //  __'  \\  // ___)  (// _  \\  \n\
|: |_)  :)(:      \"||    \\    \\ |     /   /  \\\\  \\(:  (     |: | \\  \\  \n\
(_______/  \\_______) \\___|\\____\\)    (___/    \\___)\\__/     (__|  \\__)\n";

Client_console::Client_console(void)
    : _input_fd(STDIN_FILENO), _output_fd(STDOUT_FILENO), _mode(LINE),
      _current_index(0), _cursor(0), _prompt("> "), _esc_state(0),
      _raw_mode(false), _tty(false) {
}

Client_console::Client_console(const Client_console &other)
    : _input_fd(other._input_fd), _output_fd(other._output_fd), _mode(other._mode),
      _history(other._history), _current_index(other._current_index),
      _line(other._line), _draft(other._draft), _cursor(other._cursor),
      _prompt(other._prompt), _inbuf(), _esc_state(0), _raw_mode(false),
      _tty(other._tty), _completer(other._completer) {
}

Client_console &Client_console::operator=(const Client_console &other) {
    if (this != &other) {
        _input_fd = other._input_fd;
        _output_fd = other._output_fd;
        _mode = other._mode;
        _history = other._history;
        _current_index = other._current_index;
        _line = other._line;
        _draft = other._draft;
        _cursor = other._cursor;
        _prompt = other._prompt;
        _inbuf.clear();
        _esc_state = 0;
        _tty = other._tty;
        _completer = other._completer;
    }
    return (*this);
}

Client_console::~Client_console(void) {
    _disable_raw_mode();
}

void Client_console::attach(int input_fd, int output_fd) {
    _disable_raw_mode();
    _input_fd = input_fd;
    _output_fd = output_fd;
    _inbuf.clear();
    _esc_state = 0;
    _tty = false;
}

int Client_console::get_input_fd(void) const {
    return (_input_fd);
}

int Client_console::get_output_fd(void) const {
    return (_output_fd);
}

void Client_console::set_mode(Mode mode) {
    if (_mode == mode)
        return;
    if (_mode == LINE && mode == RAW && _tty)
        _erase_line();
    _mode = mode;
    _esc_state = 0;
    if (_mode == LINE)
        _redraw();
}

Client_console::Mode Client_console::mode(void) const {
    return (_mode);
}

bool Client_console::window_size(unsigned short &rows, unsigned short &cols) const {
    struct winsize ws;

    if (ioctl(_output_fd, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
        rows = ws.ws_row;
        cols = ws.ws_col;
        return (true);
    }
    rows = 24;
    cols = 80;
    return (false);
}

void Client_console::set_prompt(const std::string &host, int port) {
    if (host.find(':') != std::string::npos)
        _prompt = "[" + host + "]:" + std::to_string(port) + "> ";
    else
        _prompt = host + ":" + std::to_string(port) + "> ";
}

void Client_console::set_completer(Completer completer) {
    _completer = std::move(completer);
}

void Client_console::start(void) {
    _tty = isatty(_input_fd);
    if (_tty)
        _enable_raw_mode();
    if (_mode == LINE)
        _redraw();
    display(welcome_message);
}

void Client_console::display(const std::string &message, bool keep_prompt) {
    if (_mode == RAW) {
        _write(message);
        return;
    }
    if (_tty)
        _erase_line();
    _write(message);
    if (message.empty() || message.back() != '\n')
        _write("\n");
    if (keep_prompt)
        _redraw();
}

int Client_console::read_input(std::string &line) {
    if (_inbuf.empty()) {
        int status = _fill_inbuf();
        if (status <= 0)
            return (status);
    }
    if (_mode == RAW)
        return (_read_raw(line));
    if (!_tty)
        return (_read_line_buffered(line));

    while (!_inbuf.empty()) {
        unsigned char c = static_cast<unsigned char>(_inbuf[0]);
        _inbuf.erase(0, 1);
        int status = _process_char(c, line);
        if (status != 0)
            return (status);
    }
    return (0);
}

bool Client_console::has_pending(void) const {
    return (!_inbuf.empty());
}

void Client_console::clear(void) {
    _history.clear();
    _current_index = 0;
    _line.clear();
    _draft.clear();
    _cursor = 0;
    _inbuf.clear();
    _esc_state = 0;
}

int Client_console::command(const std::string &command) {
    _history.push_back(command);
    _current_index = _history.size();
    _draft.clear();
    return (static_cast<int>(_history.size() - 1));
}

const std::string &Client_console::previous_command(void) {
    if (_history.empty())
        return (_draft);
    if (_current_index == _history.size())
        _draft = _line;
    if (_current_index == 0)
        return (_history[0]);
    _current_index--;
    return (_history[_current_index]);
}

const std::string &Client_console::next_command(void) {
    if (_current_index >= _history.size())
        return (_draft);
    _current_index++;
    if (_current_index >= _history.size())
        return (_draft);
    return (_history[_current_index]);
}

void Client_console::_enable_raw_mode(void) {
    if (_raw_mode)
        return;
    if (tcgetattr(_input_fd, &_orig_termios) == -1)
        return;
    struct termios raw = _orig_termios;
    raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO | IEXTEN | ISIG));
    raw.c_iflag &= static_cast<tcflag_t>(~(IXON | ICRNL));
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(_input_fd, TCSAFLUSH, &raw) == -1)
        return;
    _raw_mode = true;
}

void Client_console::_disable_raw_mode(void) {
    if (!_raw_mode)
        return;
    tcsetattr(_input_fd, TCSAFLUSH, &_orig_termios);
    _raw_mode = false;
}

void Client_console::_write(const std::string &s) const {
    if (s.empty())
        return;
    ssize_t n = ::write(_output_fd, s.c_str(), s.size());
    (void)n;
}

void Client_console::_erase_line(void) const {
    _write("\r\033[2K");
}

void Client_console::_redraw(void) const {
    if (!_tty || _mode != LINE)
        return;
    _erase_line();
    _write(_prompt);
    _write(_line);
    if (_cursor < _line.size()) {
        size_t back = _line.size() - _cursor;
        _write("\033[" + std::to_string(back) + "D");
    }
}

int Client_console::_fill_inbuf(void) {
    char buf[256];
    ssize_t n = ::read(_input_fd, buf, sizeof(buf));
    if (n <= 0)
        return (-1);
    _inbuf.append(buf, static_cast<size_t>(n));
    return (1);
}

int Client_console::_read_line_buffered(std::string &line) {
    size_t pos = _inbuf.find('\n');
    if (pos == std::string::npos)
        return (0);
    line = _inbuf.substr(0, pos);
    _inbuf.erase(0, pos + 1);
    if (!line.empty() && line.back() == '\r')
        line.pop_back();
    if (line.empty())
        return (0);
    command(line);
    return (1);
}

int Client_console::_read_raw(std::string &chunk) {
    chunk.swap(_inbuf);
    _inbuf.clear();
    if (chunk.empty())
        return (0);
    return (1);
}

void Client_console::_apply_history(const std::string &entry) {
    _line = entry;
    _cursor = _line.size();
    _redraw();
}

int Client_console::_process_char(unsigned char c, std::string &line) {
    if (_esc_state == 1) {
        _esc_state = (c == '[') ? 2 : 0;
        return (0);
    }
    if (_esc_state == 2) {
        _esc_state = 0;
        if (c == 'A')
            _apply_history(previous_command());
        else if (c == 'B')
            _apply_history(next_command());
        else if (c == 'C' && _cursor < _line.size()) {
            _cursor++;
            _write("\033[C");
        } else if (c == 'D' && _cursor > 0) {
            _cursor--;
            _write("\033[D");
        }
        return (0);
    }

    if (c == 0x1b) {
        _esc_state = 1;
        return (0);
    }
    if (c == '\r' || c == '\n') {
        _write("\r\n");
        if (_line.empty()) {
            _redraw();
            return (0);
        }
        line = _line;
        command(_line);
        _line.clear();
        _cursor = 0;
        _redraw();
        return (1);
    }
    if (c == 0x03) {
        _line.clear();
        _draft.clear();
        _cursor = 0;
        _current_index = _history.size();
        _write("^C\r\n");
        _redraw();
        return (0);
    }
    if (c == 0x04) {
        if (_line.empty()) {
            _write("\r\n");
            return (-1);
        }
        return (0);
    }
    if (c == 127 || c == 8) {
        if (_cursor == 0)
            return (0);
        _line.erase(_cursor - 1, 1);
        _cursor--;
        _redraw();
        return (0);
    }
    if (c == 0x0c) {
        _redraw();
        return (0);
    }
    if (c == 0x09) {
        if (_tty && _mode == LINE)
            _complete();
        return (0);
    }
    if (c < 32)
        return (0);

    _line.insert(_cursor, 1, static_cast<char>(c));
    _cursor++;
    _redraw();
    return (0);
}

void Client_console::_complete(void) {
    if (!_completer) {
        _write("\a");
        return;
    }

    std::vector<std::string> matches = _completer(_line, _cursor);
    if (matches.empty()) {
        _write("\a");
        return;
    }

    size_t index = 0;
    Command_handler::Token token = Command_handler::token_at(_line, _cursor, index);
    (void)index;
    if (matches.size() == 1) {
        bool add_space = matches[0].empty() || matches[0].back() != '/';
        _apply_completion(token.start, token.end, _format_completion(matches[0], token.quote, add_space));
        _redraw();
        return;
    }

    std::string common = _common_prefix(matches);
    if (common.size() > token.value.size()) {
        _apply_completion(token.start, token.end, _format_completion(common, token.quote, false));
        _redraw();
        return;
    }

    std::string listing;
    for (size_t i = 0; i < matches.size(); i++) {
        if (i != 0)
            listing += "  ";
        listing += _completion_label(matches[i]);
    }
    display(listing);
}

void Client_console::_apply_completion(size_t start, size_t end, const std::string &text) {
    if (end < start)
        end = start;
    if (end > _line.size())
        end = _line.size();
    _line.replace(start, end - start, text);
    _cursor = start + text.size();
}

std::string Client_console::_format_completion(const std::string &value, char quote, bool add_space) const {
    bool need_quote = quote != 0;
    if (!need_quote) {
        for (char c : value) {
            if (c == ' ' || c == '\t' || c == '"' || c == '\'') {
                need_quote = true;
                break;
            }
        }
    }

    std::string out;
    if (need_quote) {
        char q = quote != 0 ? quote : '"';
        out.push_back(q);
        out += value;
        out.push_back(q);
    } else
        out = value;
    if (add_space)
        out.push_back(' ');
    return (out);
}

std::string Client_console::_common_prefix(const std::vector<std::string> &matches) const {
    if (matches.empty())
        return ("");
    std::string prefix = matches[0];
    for (size_t i = 1; i < matches.size(); i++) {
        size_t n = 0;
        while (n < prefix.size() && n < matches[i].size() && prefix[n] == matches[i][n])
            n++;
        prefix.resize(n);
        if (prefix.empty())
            break;
    }
    return (prefix);
}

std::string Client_console::_completion_label(const std::string &path) const {
    if (path.empty())
        return (path);
    bool dir = path.back() == '/';
    std::string body = dir ? path.substr(0, path.size() - 1) : path;
    size_t pos = body.find_last_of('/');
    std::string label = (pos == std::string::npos) ? body : body.substr(pos + 1);
    if (dir)
        label.push_back('/');
    return (label);
}
