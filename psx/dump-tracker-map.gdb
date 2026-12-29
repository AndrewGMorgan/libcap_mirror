define dump_psx_tracker_map
  set $tmp_psx_n = psx_tracker.map_entries
  set $tmp_psx_i = 0
  while $tmp_psx_i < $tmp_psx_n
    if psx_tracker.map[$tmp_psx_i].tid != 0
      printf "[entry:%3d] tid=%d pending=%d sweep=%d retval=%d\n", $tmp_psx_i, psx_tracker.map[$tmp_psx_i].tid, psx_tracker.map[$tmp_psx_i].pending, psx_tracker.map[$tmp_psx_i].sweep, psx_tracker.map[$tmp_psx_i].retval
    end
    set $tmp_psx_i = $tmp_psx_i + 1
  end
end

document dump_psx_tracker_map
Usage: dump_psx_tracker_map
Loops over psx_tracker.map displaying active entries.
end
