type Tool = { available: boolean; version: string | null; message: string | null };
export type Runtime = {
  version: string; build?: string; system: string; architecture: string; sqlite: string;
  data_dir: string; writable: boolean; tshark: Tool; dumpcap: Tool;
  install_command: string | null; restart_required: boolean;
};
export type Dataset = { state: string; version: string | null; update?: { state: string } };
