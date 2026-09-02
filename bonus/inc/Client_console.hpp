#pragma once

#include <functional>
#include <string>
#include <termios.h>
#include <vector>

class Client_console {
    public:
        enum Mode {
            LINE,
            RAW
        };

        using Completer = std::function<std::vector<std::string>(const std::string &line, size_t cursor)>;

        Client_console(void);
        Client_console(const Client_console &other);
        Client_console &operator=(const Client_console &other);
        ~Client_console(void);

        void attach(int input_fd, int output_fd);
        int get_input_fd(void) const;
        int get_output_fd(void) const;
        void set_mode(Mode mode);
        Mode mode(void) const;
        bool window_size(unsigned short &rows, unsigned short &cols) const;

        void set_prompt(const std::string &host, int port);
        void set_completer(Completer completer);
        void start(void);
        void display(const std::string &message, bool keep_prompt = true);
        int read_input(std::string &line);
        bool has_pending(void) const;

        void clear(void);
        int command(const std::string &command);
        const std::string &previous_command(void);
        const std::string &next_command(void);
    private:
        void _enable_raw_mode(void);
        void _disable_raw_mode(void);
        void _write(const std::string &s) const;
        void _erase_line(void) const;
        void _redraw(void) const;
        int _fill_inbuf(void);
        int _read_line_buffered(std::string &line);
        int _read_raw(std::string &chunk);
        int _process_char(unsigned char c, std::string &line);
        void _apply_history(const std::string &entry);
        void _complete(void);
        void _apply_completion(size_t start, size_t end, const std::string &text);
        std::string _format_completion(const std::string &value, char quote, bool add_space) const;
        std::string _common_prefix(const std::vector<std::string> &matches) const;
        std::string _completion_label(const std::string &path) const;

        int _input_fd;
        int _output_fd;
        Mode _mode;
        std::vector<std::string> _history;
        size_t _current_index;
        std::string _line;
        std::string _draft;
        size_t _cursor;
        std::string _prompt;
        std::string _inbuf;
        int _esc_state;
        bool _raw_mode;
        bool _tty;
        struct termios _orig_termios;
        Completer _completer;
};
