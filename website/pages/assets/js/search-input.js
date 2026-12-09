const searchQuery = document.getElementById('mkdocs-search-query');
if (searchQuery) {
  const query = () => {
    if (typeof min_search_length === 'number') doSearch();
  };
  searchQuery.addEventListener('input', query);
  if (typeof searchWorker !== 'undefined') {
    searchWorker.addEventListener('message', (event) => {
      if (event.data.allowSearch && searchQuery.value) query();
    });
  }
}
