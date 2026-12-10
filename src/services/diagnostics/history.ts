/** Recognize Ownly's SVS publication names; other objects keep their full names. */
export function parseHistoryPublication(
  name: string,
  workspace: string,
  projects: { uuid: string; name: string }[],
) {
  const prefix = `${workspace}/`;
  if (!name.startsWith(prefix)) return null;
  const match = name.slice(prefix.length).match(/^([^/]+)\/(.+)\/t=(\d+)\/seq=(\d+)\/v=0(?:\/seg=\d+)?$/);
  if (!match) return null;
  const [, group, publisher, boot, seq] = match;
  const project = projects.find((project) => project.uuid === group);
  // Project IDs are nanoids. Do not mistake arbitrary versioned objects for publications.
  if (group !== 'root' && group !== '32=boot' && !project && !/^[\w-]{21}$/.test(group)) return null;
  const components = publisher.split('/');
  if (components.some((component) => !component || /^(t|seq|v|seg)=/.test(component) || component.startsWith('32=') && component !== '32=owner')) return null;
  let username = publisher === '32=owner' ? 'owner' : `/${publisher}`;
  try { username = decodeURIComponent(username); } catch { /* Keep malformed URI text readable. */ }
  return {
    group: `${prefix}${group}`,
    groupName: group === 'root' ? 'Workspace root' : group === '32=boot' ? 'Boot' : project ? `Project: ${project.name}` : `Project: ${group}`,
    username,
    boot,
    seq,
  };
}
