#pragma once
#include <atomic>
#include <string>
#include <thread>

namespace srsue { class pcsc_usim; }

class aka_ipc_server
{
public:
  aka_ipc_server(srsue::pcsc_usim* u, std::string path);
  ~aka_ipc_server();

  void start();
  void stop();

private:
  void run();

  srsue::pcsc_usim* usim;
  std::string sock_path;
  std::atomic<bool> running{false};
  std::thread th;
  int listen_fd{-1};
};
